import { DurableObject } from 'cloudflare:workers';
import { withTimeout } from './timeout';

/** How long this isolate remembers that an IP overloaded its tracker. */
const OVERLOAD_MEMORY_MS = 5_000;
/** Bounds the memory one isolate spends on remembering overloads. */
const MAX_REMEMBERED_IPS = 5_000;

const STATE_KEY = 'state';

interface State {
  hits: number[];
  windowMs: number;
}

/**
 * Sliding-window log for one key, such as an IP. A Durable Object is
 * single-threaded and hit() has no await before it has counted and stored the
 * request, so concurrent requests are counted exactly.
 *
 * Hits are stored because an idle object loses its memory after about 10
 * seconds, which is shorter than the window.
 */
export class RateLimiter extends DurableObject {
  /** One stored value, so that a request costs a single row write. */
  private state: State;

  constructor(ctx: DurableObjectState, env: unknown) {
    super(ctx, env as never);
    this.state = ctx.storage.kv.get<State>(STATE_KEY) ?? { hits: [], windowMs: 0 };
  }

  /** Records a request and reports whether the window now holds over limit. */
  async hit(limit: number, windowMs: number): Promise<boolean> {
    const now = Date.now();
    const isIdle = this.state.hits.length === 0;
    // limit + 1 hits are enough to answer the question.
    const hits = [...since(this.state.hits, now - windowMs), now].slice(-(limit + 1));
    this.state = { hits, windowMs };
    this.ctx.storage.kv.put(STATE_KEY, this.state);
    const exceeded = hits.length > limit;

    // Stored hits always have an alarm pending, so only the first one sets it.
    if (isIdle) {
      await this.ctx.storage.setAlarm(now + windowMs);
    }
    return exceeded;
  }

  /** Deletes the object's data once its window is empty. */
  async alarm(): Promise<void> {
    const { hits, windowMs } = this.state;
    const newest = since(hits, Date.now() - windowMs).at(-1);
    if (newest === undefined) {
      this.state = { hits: [], windowMs };
      await this.ctx.storage.deleteAll();
    } else {
      await this.ctx.storage.setAlarm(newest + windowMs);
    }
  }
}

function since(hits: number[], start: number): number[] {
  return hits.filter((hit) => hit > start);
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
  { limit, windowMs, timeoutMs }: { limit: number; windowMs: number; timeoutMs: number },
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
