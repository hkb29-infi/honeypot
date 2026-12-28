import { DurableObject } from 'cloudflare:workers';
import { withTimeout } from './timeout';

export const RATE_LIMIT = 15;
/** For files that a page loads by itself. One page can need dozens. */
export const ASSET_RATE_LIMIT = 300;
export const RATE_WINDOW_MS = 60_000;
export const RATE_TIMEOUT_MS = 250;

/** How long this isolate remembers that an IP overloaded its tracker. */
const OVERLOAD_MEMORY_MS = 5_000;
/** Bounds the memory one isolate spends on remembering overloads. */
const MAX_REMEMBERED_IPS = 5_000;

const HITS_KEY = 'hits';
const WINDOW_KEY = 'windowMs';

/**
 * Sliding-window log for one key, such as an IP. A Durable Object is
 * single-threaded and hit() has no await before it has counted and stored the
 * request, so concurrent requests are counted exactly.
 *
 * Hits are stored because an idle object loses its memory after about 10
 * seconds, which is shorter than the window.
 */
export class RateLimiter extends DurableObject {
  private hits: number[];
  private windowMs: number;

  constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env as never);
    this.hits = ctx.storage.kv.get<number[]>(HITS_KEY) ?? [];
    this.windowMs = ctx.storage.kv.get<number>(WINDOW_KEY) ?? RATE_WINDOW_MS;
  }

  /** Records a request and reports whether the window now holds over limit. */
  async hit(limit: number, windowMs: number): Promise<boolean> {
    const now = Date.now();
    const isIdle = this.hits.length === 0;
    if (windowMs !== this.windowMs) {
      this.windowMs = windowMs;
      this.ctx.storage.kv.put(WINDOW_KEY, windowMs);
    }
    // limit + 1 hits are enough to answer the question.
    this.hits = [...this.current(now), now].slice(-(limit + 1));
    this.ctx.storage.kv.put(HITS_KEY, this.hits);
    const exceeded = this.hits.length > limit;

    // Stored hits always have an alarm pending, so only the first one sets it.
    if (isIdle) {
      await this.ctx.storage.setAlarm(now + windowMs);
    }
    return exceeded;
  }

  /** Deletes the object's data once its window is empty. */
  async alarm(): Promise<void> {
    this.hits = this.current(Date.now());
    const newest = this.hits.at(-1);
    if (newest === undefined) {
      await this.ctx.storage.deleteAll();
    } else {
      await this.ctx.storage.setAlarm(newest + this.windowMs);
    }
  }

  private current(now: number): number[] {
    return this.hits.filter((hit) => hit > now - this.windowMs);
  }
}

/**
 * Names the client to count: an IPv4 address, or the /64 network of an IPv6
 * address. One IPv6 customer usually has a whole /64 to pick addresses from.
 */
export function clientKey(ip: string): string {
  if (!ip.includes(':') || ip.includes('.')) {
    return ip;
  }
  const [head, tail] = ip.split('::').map((part) => (part ? part.split(':') : []));
  const groups = tail
    ? [...head, ...Array<string>(Math.max(0, 8 - head.length - tail.length)).fill('0'), ...tail]
    : head;
  const network = groups.slice(0, 4).map((group) => Number.parseInt(group, 16).toString(16));
  return `${network.join(':')}::/64`;
}

const ASSET_PATH =
  /\.(?:css|m?js|map|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|webmanifest)$/i;

/**
 * Whether to count a request as a page asset. Assets are counted apart from
 * other requests rather than skipped, so adding ".css" to a path buys a higher
 * limit at most.
 */
export function isAssetRequest(method: string, pathname: string): boolean {
  return (method === 'GET' || method === 'HEAD') && ASSET_PATH.test(pathname);
}

export type RateVerdict = 'ok' | 'limited' | 'overloaded' | 'unavailable';

const overloadedUntil = new Map<string, number>();

/**
 * Asks the key's Durable Object to count a request. Never throws.
 *
 * - overloaded: the object is shedding load. It serves a single key, so the key
 *   itself is sending far too much and callers should treat it as limited.
 * - unavailable: a timeout or any other error, which says nothing about the key.
 */
export async function checkRate(
  limiter: DurableObjectNamespace<RateLimiter>,
  key: string,
  { limit = RATE_LIMIT, windowMs = RATE_WINDOW_MS, timeoutMs = RATE_TIMEOUT_MS } = {},
): Promise<RateVerdict> {
  if ((overloadedUntil.get(key) ?? 0) > Date.now()) {
    return 'overloaded';
  }
  try {
    const call = limiter.getByName(key).hit(limit, windowMs) as Promise<boolean>;
    // An overloaded object queues calls before it rejects them, so the
    // rejection can arrive after the timeout. Remember it for the next request.
    call.catch((error) => {
      if (isOverload(error)) {
        rememberOverload(key);
      }
    });
    return (await withTimeout(call, timeoutMs)) ? 'limited' : 'ok';
  } catch (error) {
    if (isOverload(error)) {
      rememberOverload(key);
      return 'overloaded';
    }
    console.error('Rate tracker unavailable', error);
    return 'unavailable';
  }
}

/** https://developers.cloudflare.com/durable-objects/best-practices/error-handling/ */
function isOverload(error: unknown): boolean {
  return (error as { overloaded?: unknown } | null)?.overloaded === true;
}

function rememberOverload(key: string): void {
  overloadedUntil.delete(key);
  overloadedUntil.set(key, Date.now() + OVERLOAD_MEMORY_MS);
  if (overloadedUntil.size > MAX_REMEMBERED_IPS) {
    overloadedUntil.delete(overloadedUntil.keys().next().value!);
  }
}

/** Clears this isolate's memory so tests start clean. */
export function resetOverloadMemory(): void {
  overloadedUntil.clear();
}
