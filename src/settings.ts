import { withTimeout } from './timeout';

export type Mode = 'enforce' | 'shadow';

/** Everything that can be tuned without a deploy. Times are in milliseconds. */
export interface Settings {
  /** 'shadow' logs what would be diverted, but sends it to the origin. */
  mode: Mode;
  /** Requests with at least this score are diverted. */
  threshold: number;
  /** Points per signal. 0 turns a signal off. */
  weights: {
    canary: number;
    userAgent: number;
    demo: number;
    injection: number;
    botScore: number;
    rate: number;
  };
  /** assetLimit is for files that a page loads by itself, such as scripts. */
  rate: { limit: number; assetLimit: number; windowMs: number; timeoutMs: number };
  ai: { timeoutMs: number; failureThreshold: number; openMs: number };
}

export const SETTINGS_KEY = 'config:settings';
/** The shortest that KV caches for. A change can take about a minute to show everywhere. */
const REFRESH_SECONDS = 30;
/** The first request in a new Worker instance waits for this read. */
const KV_TIMEOUT_MS = 1_000;

export const DEFAULT_SETTINGS: Settings = {
  mode: 'enforce',
  threshold: 50,
  weights: { canary: 80, userAgent: 50, demo: 50, injection: 90, botScore: 30, rate: 60 },
  rate: { limit: 15, assetLimit: 300, windowMs: 60_000, timeoutMs: 250 },
  ai: { timeoutMs: 8_000, failureThreshold: 5, openMs: 30_000 },
};

type Bounds<T> = { [K in keyof T]: T[K] extends number ? readonly [number, number] : Bounds<T[K]> };

/** Numbers outside these are moved to the nearest bound. */
const BOUNDS: Bounds<Omit<Settings, 'mode'>> = {
  // At 0, every request would be diverted.
  threshold: [1, 1_000],
  weights: {
    canary: [0, 1_000],
    userAgent: [0, 1_000],
    demo: [0, 1_000],
    injection: [0, 1_000],
    botScore: [0, 1_000],
    rate: [0, 1_000],
  },
  // The tracker stores limit + 1 times per IP and rewrites them on every request.
  rate: {
    limit: [1, 1_000],
    assetLimit: [1, 5_000],
    windowMs: [1_000, 3_600_000],
    timeoutMs: [10, 5_000],
  },
  ai: { timeoutMs: [500, 25_000], failureThreshold: [1, 100], openMs: [1_000, 3_600_000] },
};

interface SettingsEnv {
  THREAT_KV: KVNamespace;
  /** Default threshold, for when KV doesn't set one. */
  THREAT_THRESHOLD?: string;
}

let current: { settings: Settings; refreshAt: number } | undefined;

/**
 * Returns the settings in KV, at most about a minute old. Never throws. When
 * the entry can't be read or is invalid, the last good settings stay in use, or
 * the defaults if this isolate has none yet.
 */
export async function loadSettings(
  env: SettingsEnv,
  ctx: Pick<ExecutionContext, 'waitUntil'>,
): Promise<Settings> {
  if (!current) {
    return refresh(env);
  }
  const { settings } = current;
  if (Date.now() >= current.refreshAt) {
    // Set first, so that one request refreshes and nobody waits for it.
    current.refreshAt = Date.now() + REFRESH_SECONDS * 1_000;
    ctx.waitUntil(refresh(env));
  }
  return settings;
}

async function refresh(env: SettingsEnv): Promise<Settings> {
  const defaults = defaultSettings(env);
  let settings = current?.settings ?? defaults;
  try {
    const stored = await withTimeout(
      env.THREAT_KV.get(SETTINGS_KEY, { cacheTtl: REFRESH_SECONDS }),
      KV_TIMEOUT_MS,
    );
    settings = stored === null ? defaults : parseSettings(JSON.parse(stored), defaults);
  } catch (error) {
    console.error('Could not use the settings in KV, keeping the previous ones', error);
  }
  current = { settings, refreshAt: Date.now() + REFRESH_SECONDS * 1_000 };
  return settings;
}

function defaultSettings(env: SettingsEnv): Settings {
  if (!env.THREAT_THRESHOLD) {
    return DEFAULT_SETTINGS;
  }
  const threshold = Number(env.THREAT_THRESHOLD);
  if (!Number.isFinite(threshold)) {
    console.error(`Ignoring invalid THREAT_THRESHOLD: ${env.THREAT_THRESHOLD}`);
    return DEFAULT_SETTINGS;
  }
  return { ...DEFAULT_SETTINGS, threshold: clamp('threshold', threshold, BOUNDS.threshold) };
}

/**
 * Fills in what is missing from the defaults and moves numbers into bounds.
 * Throws on an unknown name, mode or type, because a typo that is skipped
 * quietly could leave the Worker in the wrong mode.
 */
export function parseSettings(input: unknown, defaults: Settings = DEFAULT_SETTINGS): Settings {
  if (!isObject(input)) {
    throw new Error('Settings must be a JSON object');
  }
  const { mode = defaults.mode, ...numbers } = input;
  if (mode !== 'enforce' && mode !== 'shadow') {
    throw new Error('mode must be "enforce" or "shadow"');
  }
  const { mode: _, ...numberDefaults } = defaults;
  return { mode, ...parseNumbers(numbers, numberDefaults, BOUNDS, '') };
}

function parseNumbers<T extends object>(
  input: Record<string, unknown>,
  defaults: T,
  bounds: object,
  prefix: string,
): T {
  const result = { ...defaults } as Record<string, unknown>;
  for (const [name, value] of Object.entries(input)) {
    const path = prefix + name;
    if (!Object.hasOwn(bounds, name)) {
      throw new Error(`Unknown setting: ${path}`);
    }
    const bound = (bounds as Record<string, object>)[name];
    if (Array.isArray(bound)) {
      if (typeof value !== 'number') {
        throw new Error(`${path} must be a number`);
      }
      result[name] = clamp(path, value, bound as unknown as readonly [number, number]);
    } else {
      if (!isObject(value)) {
        throw new Error(`${path} must be an object`);
      }
      result[name] = parseNumbers(value, result[name] as object, bound, `${path}.`);
    }
  }
  return result as T;
}

function clamp(name: string, value: number, [min, max]: readonly [number, number]): number {
  const clamped = Math.min(max, Math.max(min, Math.round(value)));
  if (clamped !== value) {
    console.warn(`Setting ${name} changed from ${value} to ${clamped}`);
  }
  return clamped;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Clears this isolate's copy so tests start clean. */
export function resetSettings(): void {
  current = undefined;
}
