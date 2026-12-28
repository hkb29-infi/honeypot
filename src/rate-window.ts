export const RATE_LIMIT = 15;
export const RATE_WINDOW_MS = 60_000;

/** KV rejects more than one write per second to the same key. */
const KV_WRITE_INTERVAL_MS = 1_000;
/** Bounds the memory one isolate spends on tracking clients. */
const MAX_TRACKED_IPS = 5_000;

interface ClientWindow {
  hits: number[];
  lastWrite: number;
}

const clients = new Map<string, ClientWindow>();

/**
 * Records a request and reports whether the client made more than RATE_LIMIT
 * requests in the last RATE_WINDOW_MS.
 *
 * Each isolate counts its own requests in memory and shares them through KV at
 * most once a second. KV is eventually consistent, so a client spread across
 * locations can be undercounted for a while. A KV failure never fails the
 * request: scoring continues with what this isolate has seen.
 */
export async function exceedsRateLimit(
  ip: string,
  kv: KVNamespace,
  ctx: Pick<ExecutionContext, 'waitUntil'>,
): Promise<boolean> {
  const key = `rate:v2:${ip}`;
  const shared = await readHits(kv, key);

  // Everything from here to the KV write is synchronous, so concurrent
  // requests in this isolate can't overwrite each other's hits.
  const now = Date.now();
  const client = clients.get(ip) ?? { hits: [], lastWrite: -Infinity };
  const recent = new Set(
    [...shared, ...client.hits].filter((hit) => hit > now - RATE_WINDOW_MS),
  );
  let hit = now;
  while (recent.has(hit)) {
    hit += 0.01; // Keep requests from the same millisecond distinct.
  }
  recent.add(hit);

  // RATE_LIMIT + 1 hits are enough to answer the question.
  client.hits = [...recent].sort((a, b) => a - b).slice(-(RATE_LIMIT + 1));
  clients.delete(ip);
  clients.set(ip, client);
  if (clients.size > MAX_TRACKED_IPS) {
    clients.delete(clients.keys().next().value!);
  }

  if (now - client.lastWrite >= KV_WRITE_INTERVAL_MS) {
    client.lastWrite = now;
    ctx.waitUntil(
      kv
        .put(key, JSON.stringify(client.hits), {
          expirationTtl: RATE_WINDOW_MS / 1_000,
        })
        .catch((error) => console.error('Could not share rate window', error)),
    );
  }

  return client.hits.length > RATE_LIMIT;
}

async function readHits(kv: KVNamespace, key: string): Promise<number[]> {
  try {
    const hits: unknown = JSON.parse((await kv.get(key)) ?? '[]');
    return Array.isArray(hits)
      ? hits.filter((hit): hit is number => typeof hit === 'number')
      : [];
  } catch (error) {
    console.error('Could not read rate window', error);
    return [];
  }
}

/** Clears this isolate's counts so tests start clean. */
export function resetRateWindows(): void {
  clients.clear();
}
