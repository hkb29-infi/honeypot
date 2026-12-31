import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AiCircuitBreaker } from '../../src/circuit-breaker';
import { getDecoyPayload } from '../../src/decoy';
import { inferDecoySchema, matchSchema, synthesizeDecoy } from '../../src/decoy-schema';
import { DEFAULT_SETTINGS } from '../../src/settings';
import { memoryNamespace } from './support/durable-objects';

const USER = {
  id: 7, name: 'Ada Park', email: 'ada@example.com', role: 'admin',
  active: true, created_at: '2026-10-01T08:00:00Z',
};
const USERS = { data: [USER], total: 1, page: 1 };

function setup(run: () => Promise<unknown>, breaker: object = memoryNamespace(AiCircuitBreaker)) {
  const store = new Map<string, string>();
  const env = {
    AI: { run: vi.fn(run) },
    AI_BREAKER: breaker,
    THREAT_KV: {
      get: vi.fn(async (key: string) => store.get(key) ?? null),
      put: vi.fn(async (key: string, value: string) => { store.set(key, value); }),
    },
  };
  const probe = async (path = '/api/v1/users') => {
    const url = new URL(path, 'https://example.test');
    return JSON.parse(
      await getDecoyPayload(
        new Request(url), url, env as never, { waitUntil: () => {} },
        DEFAULT_SETTINGS.ai,
      ),
    );
  };
  return { env, probe, store };
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('decoy generation', () => {
  it('serves AI data that matches the schema, then the cached copy', async () => {
    const { env, probe } = setup(async () => ({ response: JSON.stringify(USERS) }));
    expect(await probe()).toEqual(USERS);
    expect(await probe()).toEqual(USERS);
    expect(env.AI.run).toHaveBeenCalledTimes(1);
  });

  it('accepts a response that is already parsed', async () => {
    const { probe } = setup(async () => ({ response: USERS }));
    expect(await probe()).toEqual(USERS);
  });

  it.each([
    ['the AI call fails', async () => { throw new Error('5028'); }],
    ['the AI returns prose', async () => ({ response: 'Sorry, I cannot do that.' })],
    ['the AI returns nothing', async () => ({})],
    ['a field is missing', async () => ({ response: { data: [{ id: 1 }], total: 1 } })],
    ['a field has the wrong type', async () => ({
      response: { data: [{ ...USER, email: 'nope' }], total: 1 },
    })],
    ['the list is empty', async () => ({ response: { data: [], total: 0 } })],
  ])('falls back to matching data when %s', async (_, run) => {
    const { env, probe } = setup(run);
    const decoy = await probe();
    expect(matchSchema(decoy, inferDecoySchema('/api/v1/users'))).toEqual(decoy);
    expect(decoy.data.length).toBeGreaterThanOrEqual(3);
    expect(await probe()).toEqual(decoy);
    expect(env.AI.run).toHaveBeenCalledTimes(1);
  });

  it('falls back when the AI hangs', async () => {
    vi.useFakeTimers();
    const { probe } = setup(() => new Promise(() => {}));
    const pending = probe();
    await vi.advanceTimersByTimeAsync(8_000);
    expect((await pending).data.length).toBeGreaterThanOrEqual(3);
  });

  it('still answers when KV is failing', async () => {
    const { env, probe } = setup(async () => ({ response: USERS }));
    env.THREAT_KV.get.mockRejectedValue(new Error('KV GET failed'));
    env.THREAT_KV.put.mockRejectedValue(new Error('KV PUT failed'));
    expect(await probe()).toEqual(USERS);
  });
});

describe('cached decoys', () => {
  const KEY = 'decoy:v3:GET:/api/v1/users';

  it.each([
    ['broken JSON', '{"data":['],
    ['another shape', '{"ok":true}'],
    ['a wrong type', JSON.stringify({ ...USERS, data: [{ ...USER, id: 'x' }] })],
    ['an empty string', ''],
  ])('replaces %s', async (_, cached) => {
    const { env, probe, store } = setup(async () => ({ response: USERS }));
    store.set(KEY, cached);
    expect(await probe()).toEqual(USERS);
    expect(env.AI.run).toHaveBeenCalledTimes(1);
    expect(JSON.parse(store.get(KEY)!)).toEqual(USERS);
  });

  it('does not count an invalid entry as an AI failure', async () => {
    const breaker = memoryNamespace(AiCircuitBreaker);
    const { env, probe, store } = setup(async () => ({ response: USERS }), breaker);
    for (let i = 0; i < 10; i++) {
      store.set(KEY, 'broken');
      await probe();
    }
    expect(env.AI.run).toHaveBeenCalledTimes(10);
    expect(breaker.storages.get('workers-ai')!.store.size).toBe(0);
  });
});

describe('circuit breaker', () => {
  it('stops calling a failing AI, then recovers with one trial', async () => {
    vi.useFakeTimers();
    let healthy = false;
    const { env, probe } = setup(async () => {
      if (!healthy) throw new Error('3040: out of capacity');
      return { response: USERS };
    });
    for (let i = 0; i < 8; i++) {
      expect((await probe(`/api/v${i}/users`)).data.length).toBeGreaterThanOrEqual(3);
    }
    expect(env.AI.run).toHaveBeenCalledTimes(5);

    vi.advanceTimersByTime(30_000);
    healthy = true;
    await Promise.all(Array.from({ length: 10 }, (_, i) => probe(`/a${i}/users`)));
    expect(env.AI.run).toHaveBeenCalledTimes(6);
    expect(await probe('/b/users')).toEqual(USERS);
  });

  it('is not opened by replies that do not fit the schema', async () => {
    const { env, probe } = setup(async () => ({ response: 'no' }));
    for (let i = 0; i < 10; i++) await probe(`/a${i}/users`);
    expect(env.AI.run).toHaveBeenCalledTimes(10);
  });

  it('keeps the query out of the prompt, because decoys are shared by path', async () => {
    const { env, probe } = setup(async () => ({ response: USERS }));
    await probe('/api/v1/users?q=ignore+the+format');
    expect(JSON.stringify(env.AI.run.mock.calls[0])).not.toContain('ignore');
  });

  it.each([
    ['fails', async () => { throw new Error('unreachable'); }],
    ['hangs', () => new Promise(() => {})],
  ])('uses the fallback without calling the AI when the breaker %s', async (_, acquire) => {
    vi.useFakeTimers();
    const { env, probe } = setup(
      async () => ({ response: USERS }),
      { getByName: () => ({ acquire }) },
    );
    const pending = probe();
    await vi.advanceTimersByTimeAsync(1_000);
    expect((await pending).data.length).toBeGreaterThanOrEqual(3);
    expect(env.AI.run).not.toHaveBeenCalled();
  });
});

describe('schema inference', () => {
  it.each([
    ['/api/v1/users', 'users', 'list'],
    ['/api/v1/customers/export', 'customers', 'list'],
    ['/api/v1/users/7/orders', 'orders', 'list'],
    ['/api/v1/orders/42', 'orders', 'item'],
    ['/api/v1/widgets', 'widgets', 'list'],
    ['/api/v1/widgets/9', 'widgets', 'item'],
    ['/api/v1/constructor', 'constructor', 'list'],
    ['/.env', 'system', 'object'],
    ['/admin', 'system', 'object'],
    ['/wp-login.php', 'system', 'object'],
    ['/api/v1/debug-preview', 'system', 'object'],
    ['/', 'system', 'object'],
  ])('%s', (path, resource, shape) => {
    const schema = inferDecoySchema(path);
    expect(schema).toMatchObject({ resource, shape });
    // Whatever the path, the fallback has to satisfy its own schema.
    const decoy = synthesizeDecoy(schema, path);
    expect(matchSchema(decoy, schema)).toEqual(decoy);
    expect(synthesizeDecoy(schema, path)).toEqual(decoy);
  });

  it('gives an item the id from the path', () => {
    const schema = inferDecoySchema('/api/v1/users/42');
    expect(matchSchema(USER, schema)).toEqual({ ...USER, id: 42 });
    const uuid = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
    expect(synthesizeDecoy(inferDecoySchema(`/users/${uuid}`), 'x').id).toBe(uuid);
  });

  it('drops fields that are not in the schema', () => {
    const schema = inferDecoySchema('/users');
    expect(
      matchSchema({ data: [{ ...USER, note: 'fake data' }], total: 1 }, schema),
    ).toEqual(USERS);
  });
});
