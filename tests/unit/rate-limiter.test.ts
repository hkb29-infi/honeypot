import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { assessThreat, type Env } from '../../src/index';
import { checkRate, clientKey, isAssetRequest, RateLimiter, resetOverloadMemory } from '../../src/rate-limiter';
import { DEFAULT_SETTINGS } from '../../src/settings';
import { memoryNamespace } from './support/durable-objects';

const IP = '192.0.2.10';
const LIMITED = { score: 60, reasons: ['Rate anomaly (over 15 req in 60s)'] };
const OVERLOADED = { score: 60, reasons: ['Rate anomaly (tracker overloaded by this IP)'] };
const CLEAN = { score: 0, reasons: [] };

function browse(limiter: object, path = '/catalog', ip = IP) {
  return assessThreat(
    new Request(`https://example.test${path}`, {
      headers: { 'User-Agent': 'Mozilla/5.0', 'CF-Connecting-IP': ip },
    }),
    { RATE_LIMITER: limiter } as unknown as Env,
    DEFAULT_SETTINGS,
  );
}

/** A namespace whose every call behaves like the given function. */
const failing = (hit: () => Promise<boolean>) => ({ getByName: vi.fn(() => ({ hit })) });
const overload = () => Object.assign(new Error('Durable Object is overloaded'), { overloaded: true });

beforeEach(() => {
  resetOverloadMemory();
  vi.useFakeTimers();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('sliding rate window', () => {
  it('flags the 16th request inside 60 seconds', async () => {
    const limiter = memoryNamespace(RateLimiter);
    for (let i = 0; i < 15; i++) expect(await browse(limiter)).toEqual(CLEAN);
    expect(await browse(limiter)).toEqual(LIMITED);
  });

  it('counts concurrent requests exactly', async () => {
    const limiter = memoryNamespace(RateLimiter);
    const results = await Promise.all(Array.from({ length: 200 }, () => browse(limiter)));
    expect(results.filter(({ score }) => score === 0)).toHaveLength(15);
  });

  it('never flags a client that sends one request every 50 seconds', async () => {
    const limiter = memoryNamespace(RateLimiter);
    for (let i = 0; i < 40; i++) {
      expect(await browse(limiter)).toEqual(CLEAN);
      vi.advanceTimersByTime(50_000);
    }
  });

  it('slides: each hit leaves the window 60 seconds after it was made', async () => {
    const limiter = memoryNamespace(RateLimiter);
    await browse(limiter);
    vi.advanceTimersByTime(30_000);
    for (let i = 0; i < 14; i++) await browse(limiter);
    vi.advanceTimersByTime(30_000); // The first hit has just left.
    expect(await browse(limiter)).toEqual(CLEAN);
    expect(await browse(limiter)).toEqual(LIMITED);
  });

  it('keeps counting after the object loses its memory', async () => {
    const limiter = memoryNamespace(RateLimiter);
    for (let i = 0; i < 15; i++) await browse(limiter);
    limiter.hibernate();
    expect(await browse(limiter)).toEqual(LIMITED);
  });

  it('counts each IP on its own', async () => {
    const limiter = memoryNamespace(RateLimiter);
    for (let i = 0; i < 16; i++) await browse(limiter);
    expect(await browse(limiter, '/catalog', '192.0.2.11')).toEqual(CLEAN);
  });

  it('counts an IPv6 /64 network as one client', async () => {
    const limiter = memoryNamespace(RateLimiter);
    for (let i = 0; i < 15; i++) {
      expect(await browse(limiter, '/catalog', `2001:db8:0:7::${i.toString(16)}`)).toEqual(CLEAN);
    }
    expect((await browse(limiter, '/catalog', '2001:db8:0:7:a:b:c:d')).score).toBe(60);
    expect(await browse(limiter, '/catalog', '2001:db8:0:8::1')).toEqual(CLEAN);
  });

  it.each([
    ['192.0.2.1', '192.0.2.1'],
    ['2001:db8::1', '2001:db8:0:0::/64'],
    ['2001:0DB8:0000:0000:1:2:3:4', '2001:db8:0:0::/64'],
    ['2001:db8:1:2:3::', '2001:db8:1:2::/64'],
    ['::1', '0:0:0:0::/64'],
    ['::ffff:192.0.2.1', '::ffff:192.0.2.1'],
  ])('counts %s as %s', (ip, key) => expect(clientKey(ip)).toBe(key));

  it('lets an ordinary page load with 60 assets through', async () => {
    const limiter = memoryNamespace(RateLimiter);
    const paths = ['/', ...Array.from({ length: 60 }, (_, i) => `/static/chunk-${i}.js`), '/api/me'];
    const results = await Promise.all(paths.map((path) => browse(limiter, path)));
    expect(results.every(({ score }) => score === 0)).toBe(true);
  });

  it('limits assets too, without counting them as other requests', async () => {
    const limiter = memoryNamespace(RateLimiter);
    for (let i = 0; i < 300; i++) expect(await browse(limiter, '/api/users/1.css')).toEqual(CLEAN);
    expect((await browse(limiter, '/api/users/1.css')).score).toBe(60);
    expect(await browse(limiter)).toEqual(CLEAN);
  });

  it.each([
    ['GET', '/app.css', true], ['HEAD', '/img/A.PNG', true], ['POST', '/app.css', false],
    ['GET', '/data.json', false], ['GET', '/css', false], ['GET', '/a.css/users', false],
  ])('%s %s is an asset: %s', (method, path, expected) => {
    expect(isAssetRequest(method, path)).toBe(expected);
  });

  it('deletes its data once the window is empty', async () => {
    const limiter = memoryNamespace(RateLimiter);
    await browse(limiter);
    const storage = limiter.storages.get(IP)!;
    const firstAlarm = storage.alarmAt!;
    vi.advanceTimersByTime(20_000);
    await browse(limiter);
    expect(storage.setAlarm).toHaveBeenCalledTimes(1);

    vi.setSystemTime(firstAlarm);
    await limiter.getByName(IP).alarm();
    expect(storage.alarmAt).toBe(firstAlarm + 20_000);
    expect(storage.store.size).toBe(1);

    vi.setSystemTime(firstAlarm + 20_000);
    await limiter.getByName(IP).alarm();
    expect(storage.store.size).toBe(0);
    await browse(limiter);
    expect(storage.alarmAt).toBe(Date.now() + 60_000);
  });
});

describe('when the tracker fails', () => {
  it('scores an overload as a rate anomaly, and stops calling for a while', async () => {
    const limiter = failing(async () => { throw overload(); });
    expect(await browse(limiter)).toEqual(OVERLOADED);
    expect(await browse(limiter)).toEqual(OVERLOADED);
    expect(limiter.getByName).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(5_000);
    await browse(limiter);
    expect(limiter.getByName).toHaveBeenCalledTimes(2);
  });

  it('remembers an overload that is reported after the timeout', async () => {
    const limiter = failing(
      () => new Promise((_, reject) => setTimeout(() => reject(overload()), 2_000)),
    );
    const first = browse(limiter);
    await vi.advanceTimersByTimeAsync(250);
    expect(await first).toEqual(CLEAN);
    await vi.advanceTimersByTimeAsync(1_750);
    expect(await browse(limiter)).toEqual(OVERLOADED);
    expect(await checkRate(memoryNamespace(RateLimiter) as never, 'another IP', DEFAULT_SETTINGS.rate)).toBe('ok');
  });

  it('leaves the rate signal out on a timeout', async () => {
    const pending = browse(failing(() => new Promise(() => {})));
    await vi.advanceTimersByTimeAsync(250);
    expect(await pending).toEqual(CLEAN);
  });

  it('leaves the rate signal out on an unrelated error', async () => {
    expect(await browse(failing(async () => { throw new Error('Internal error'); }))).toEqual(CLEAN);
    expect(await browse({ getByName() { throw new Error('No such binding'); } })).toEqual(CLEAN);
  });
});

it('does not call the tracker for a request that is already diverted', async () => {
  const limiter = memoryNamespace(RateLimiter);
  expect((await browse(limiter, '/admin')).score).toBe(80);
  expect(limiter.getByName).not.toHaveBeenCalled();
});
