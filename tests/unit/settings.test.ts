import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AiCircuitBreaker } from '../../src/circuit-breaker';
import worker, { type Env } from '../../src/index';
import { RateLimiter, resetOverloadMemory } from '../../src/rate-limiter';
import {
  DEFAULT_SETTINGS, loadSettings, parseSettings, resetSettings, SETTINGS_KEY,
} from '../../src/settings';
import { memoryNamespace } from './support/durable-objects';

beforeEach(() => {
  resetSettings();
  resetOverloadMemory();
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.spyOn(console, 'error').mockImplementation(() => {});
  vi.spyOn(console, 'warn').mockImplementation(() => {});
});
afterEach(() => {
  resetSettings();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('parseSettings', () => {
  it('fills in what is missing', () => {
    expect(parseSettings({})).toEqual(DEFAULT_SETTINGS);
    expect(parseSettings({ mode: 'shadow', rate: { limit: 40 } })).toEqual({
      ...DEFAULT_SETTINGS, mode: 'shadow', rate: { ...DEFAULT_SETTINGS.rate, limit: 40 },
    });
  });

  it('moves every number into its bounds', () => {
    const extreme = (value: number) =>
      parseSettings({
        threshold: value,
        weights: { canary: value, userAgent: value, demo: value, injection: value, botScore: value, rate: value },
        rate: { limit: value, assetLimit: value, windowMs: value, timeoutMs: value },
        ai: { timeoutMs: value, failureThreshold: value, openMs: value },
      });
    expect(extreme(-1e9)).toEqual({
      mode: 'enforce',
      threshold: 1,
      weights: { canary: 0, userAgent: 0, demo: 0, injection: 0, botScore: 0, rate: 0 },
      rate: { limit: 1, assetLimit: 1, windowMs: 1_000, timeoutMs: 10 },
      ai: { timeoutMs: 500, failureThreshold: 1, openMs: 1_000 },
    });
    expect(extreme(1e9)).toEqual({
      mode: 'enforce',
      threshold: 1_000,
      weights: { canary: 1_000, userAgent: 1_000, demo: 1_000, injection: 1_000, botScore: 1_000, rate: 1_000 },
      rate: { limit: 1_000, assetLimit: 5_000, windowMs: 3_600_000, timeoutMs: 5_000 },
      ai: { timeoutMs: 25_000, failureThreshold: 100, openMs: 3_600_000 },
    });
    expect(parseSettings({ threshold: 60.6 }).threshold).toBe(61);
  });

  it.each([
    [[]], ['shadow'], [null], [{ mode: 'Shadow' }], [{ mode: null }], [{ threshold: '50' }],
    [{ threshold: null }], [{ treshold: 50 }], [{ rate: 15 }], [{ rate: { max: 15 } }],
    [JSON.parse('{"__proto__":{"a":1}}')], [{ toString: 1 }],
  ])('rejects %j', (input) => {
    expect(() => parseSettings(input)).toThrow();
  });
});

describe('loadSettings', () => {
  function setup(stored: string | null = null) {
    const get = vi.fn(async (): Promise<string | null> => stored);
    let refreshed: Promise<unknown> = Promise.resolve();
    const load = (env: object = {}) =>
      loadSettings({ THREAT_KV: { get } as unknown as KVNamespace, ...env }, {
        waitUntil: (promise) => { refreshed = promise; },
      });
    const reload = async () => {
      vi.setSystemTime(Date.now() + 30_000);
      await load();
      await refreshed;
      return load();
    };
    return { get, load, reload };
  }

  it('reads KV once per 30 seconds and picks up changes and removal', async () => {
    const { get, load, reload } = setup('{"mode":"shadow"}');
    for (let i = 0; i < 5; i++) expect((await load()).mode).toBe('shadow');
    expect(get).toHaveBeenCalledTimes(1);
    get.mockResolvedValue('{"threshold":70}');
    expect(await reload()).toEqual({ ...DEFAULT_SETTINGS, threshold: 70 });
    get.mockResolvedValue(null);
    expect(await reload()).toEqual(DEFAULT_SETTINGS);
  });

  it('keeps the last good settings when the entry is broken or KV fails', async () => {
    const { get, reload } = setup('{"mode":"shadow"}');
    await reload();
    get.mockResolvedValue('{"mode":"shdow"}');
    expect((await reload()).mode).toBe('shadow');
    get.mockResolvedValue('{');
    expect((await reload()).mode).toBe('shadow');
    get.mockRejectedValue(new Error('KV GET failed'));
    expect((await reload()).mode).toBe('shadow');
  });

  it('starts with the defaults when the first read fails', async () => {
    expect(await setup('{').load()).toEqual(DEFAULT_SETTINGS);
  });

  it('does not wait for a KV read that hangs', async () => {
    vi.useFakeTimers();
    const { get, load } = setup();
    get.mockReturnValue(new Promise(() => {}));
    const pending = load();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await pending).toEqual(DEFAULT_SETTINGS);
  });

  it.each([['70', 70], ['0', 1], ['abc', 50], [undefined, 50]])(
    'uses THREAT_THRESHOLD=%s as the default', async (value, expected) => {
      expect((await setup().load({ THREAT_THRESHOLD: value })).threshold).toBe(expected);
    },
  );
});

describe('worker', () => {
  function setup(settings: object) {
    const bind = vi.fn((..._values: unknown[]) => ({ run: async () => {} }));
    const kv = {
      get: vi.fn(async (key: string) => (key === SETTINGS_KEY ? JSON.stringify(settings) : null)),
      put: vi.fn(async () => {}),
    };
    const env = {
      THREAT_KV: kv,
      AI: { run: vi.fn(async () => { throw new Error('unused'); }) },
      AI_BREAKER: memoryNamespace(AiCircuitBreaker),
      RATE_LIMITER: memoryNamespace(RateLimiter),
      DB: { prepare: () => ({ bind }) },
    };
    const visit = async (path: string, init: RequestInit = {}) => {
      const response = await worker.fetch(
        new Request(`https://example.test${path}`, { headers: { 'User-Agent': 'Mozilla/5.0' }, ...init }),
        env as unknown as Env,
        { waitUntil: () => {} } as unknown as ExecutionContext,
      );
      return ((await response.json()) as { ok?: boolean }).ok ? 'origin' : 'decoy';
    };
    return { env, kv, bind, visit };
  }

  it('in shadow mode logs the attack and does nothing else', async () => {
    const { env, kv, bind, visit } = setup({ mode: 'shadow' });
    expect(await visit('/admin')).toBe('origin');
    expect(bind).toHaveBeenCalledTimes(1);
    expect(bind.mock.calls[0].slice(-3)).toEqual([80, 'shadow', '']);
    expect(env.AI.run).not.toHaveBeenCalled();
    expect(env.AI_BREAKER.getByName).not.toHaveBeenCalled();
    expect(kv.put).not.toHaveBeenCalled();
    expect(kv.get.mock.calls.map(([key]) => key)).toEqual([SETTINGS_KEY]);
  });

  it('in enforce mode serves and logs a decoy', async () => {
    const { bind, visit } = setup({ mode: 'enforce' });
    expect(await visit('/admin')).toBe('decoy');
    expect(bind.mock.calls[0].slice(-3)).toEqual([80, 'enforce', expect.stringContaining('"service"')]);
  });

  it('applies thresholds, weights and rate limits from KV', async () => {
    const { env, visit } = setup({ threshold: 100, weights: { canary: 0 }, rate: { limit: 2 } });
    expect(await visit('/admin')).toBe('origin');
    expect(await visit('/x', { headers: { 'User-Agent': 'curl/8' } })).toBe('origin');
    expect(await visit('/x', { headers: { 'User-Agent': 'curl/8' } })).toBe('decoy');
    expect(env.RATE_LIMITER.getByName).toHaveBeenCalledTimes(3);
  });

  it('applies the asset limit from KV', async () => {
    const { visit } = setup({ rate: { limit: 1, assetLimit: 2 } });
    expect(await visit('/app.css')).toBe('origin');
    expect(await visit('/app.js')).toBe('origin');
    expect(await visit('/app.png')).toBe('decoy');
    expect(await visit('/')).toBe('origin');
  });

  it('skips the tracker when the rate signal is off', async () => {
    const { env, visit } = setup({ weights: { rate: 0 } });
    expect(await visit('/x')).toBe('origin');
    expect(env.RATE_LIMITER.getByName).not.toHaveBeenCalled();
  });
});
