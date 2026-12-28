import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AiCircuitBreaker, type Permit } from '../../src/circuit-breaker';
import { memoryNamespace } from './support/durable-objects';

const SETTINGS = { failureThreshold: 3, openMs: 30_000, leaseMs: 10_000 };

function setup() {
  const namespace = memoryNamespace(AiCircuitBreaker);
  const breaker = () => namespace.getByName('b');
  const acquire = () => breaker().acquire(SETTINGS);
  const report = (ok: boolean, permit: Permit = {}) => breaker().report(ok, permit, SETTINGS);
  const trip = () => { for (let i = 0; i < 3; i++) report(false); };
  return { namespace, acquire, report, trip };
}

beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

describe('AiCircuitBreaker', () => {
  it('opens after enough failures in a row', () => {
    const { acquire, report } = setup();
    report(false);
    report(false);
    report(true);
    report(false);
    report(false);
    expect(acquire()).toEqual({});
    report(false);
    expect(acquire()).toBeNull();
  });

  it('gives out one trial when the open period ends', () => {
    const { acquire, trip } = setup();
    trip();
    vi.advanceTimersByTime(29_999);
    expect(acquire()).toBeNull();
    vi.advanceTimersByTime(1);
    expect(acquire()).toEqual({ trialId: expect.any(String) });
    expect(acquire()).toBeNull();
  });

  it('closes when the trial succeeds and reopens when it fails', () => {
    const { acquire, report, trip } = setup();
    trip();
    vi.advanceTimersByTime(30_000);
    report(false, acquire()!);
    expect(acquire()).toBeNull();
    vi.advanceTimersByTime(30_000);
    report(true, acquire()!);
    expect(acquire()).toEqual({});
  });

  it('replaces a trial that never reports, and ignores its late result', () => {
    const { acquire, report, trip } = setup();
    trip();
    vi.advanceTimersByTime(30_000);
    const hung = acquire()!;
    vi.advanceTimersByTime(9_999);
    expect(acquire()).toBeNull();
    vi.advanceTimersByTime(1);
    const next = acquire()!;
    expect(next.trialId).not.toBe(hung.trialId);
    report(true, hung);
    expect(acquire()).toBeNull();
    report(true, next);
    expect(acquire()).toEqual({});
  });

  it('ignores results of calls made before it opened', () => {
    const { acquire, report, trip } = setup();
    trip();
    report(true);
    expect(acquire()).toBeNull();
    vi.advanceTimersByTime(30_000);
    acquire();
    report(true);
    expect(acquire()).toBeNull();
  });

  it('stays open after the object loses its memory', () => {
    const { namespace, acquire, trip } = setup();
    trip();
    namespace.hibernate();
    expect(acquire()).toBeNull();
  });

  it('writes nothing while the AI is healthy', () => {
    const { namespace, acquire, report } = setup();
    for (let i = 0; i < 5; i++) report(true, acquire()!);
    expect(namespace.storages.get('b')!.kv.put).not.toHaveBeenCalled();
  });
});
