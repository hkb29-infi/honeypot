import {
  acquirePermit,
  reportResult,
  type AiCircuitBreaker,
  type BreakerSettings,
} from './circuit-breaker';
import {
  describeSchema,
  inferDecoySchema,
  matchSchema,
  synthesizeDecoy,
  type DecoySchema,
} from './decoy-schema';
import type { Settings } from './settings';
import { withTimeout } from './timeout';

export const DECOY_MODEL = '@cf/meta/llama-4-scout-17b-16e-instruct';
const DECOY_CACHE_VERSION = 'v3';
const DECOY_CACHE_SECONDS = 600;
/** A trial's lease outlasts its AI call, so a healthy trial reports in time. */
const LEASE_MARGIN_MS = 5_000;

interface DecoyEnv {
  AI: Ai;
  AI_BREAKER: DurableObjectNamespace<AiCircuitBreaker>;
  THREAT_KV: KVNamespace;
}

/**
 * Returns fake JSON for the probed endpoint, and never throws. The AI writes
 * the data. If it fails, takes too long or doesn't match the endpoint's schema,
 * or the circuit breaker is open, the same schema is filled in
 * deterministically instead.
 */
export async function getDecoyPayload(
  request: Request,
  url: URL,
  env: DecoyEnv,
  ctx: Pick<ExecutionContext, 'waitUntil'>,
  ai: Settings['ai'],
): Promise<string> {
  const endpoint = `${request.method}:${url.pathname}`;
  const cacheKey = `decoy:${DECOY_CACHE_VERSION}:${endpoint}`;
  const schema = inferDecoySchema(url.pathname);

  const cached = await readCachedDecoy(env.THREAT_KV, cacheKey, schema);
  if (cached) {
    return cached;
  }

  const decoy = await tryGenerateDecoy(request, url, env, ctx, schema, ai);
  const payload = JSON.stringify(decoy ?? synthesizeDecoy(schema, endpoint));
  // Fallbacks are cached too, so repeat probes keep seeing the same data.
  ctx.waitUntil(
    env.THREAT_KV.put(cacheKey, payload, {
      expirationTtl: DECOY_CACHE_SECONDS,
    }).catch((error) => console.error('Could not cache decoy', error)),
  );
  return payload;
}

/** Returns undefined for a missing, unreadable or invalid entry. */
async function readCachedDecoy(
  kv: KVNamespace,
  key: string,
  schema: DecoySchema,
): Promise<string | undefined> {
  try {
    const cached = await kv.get(key);
    if (cached === null) {
      return undefined;
    }
    const decoy = matchSchema(JSON.parse(cached), schema);
    if (decoy) {
      return JSON.stringify(decoy);
    }
    console.error('Cached decoy does not match the schema');
  } catch (error) {
    console.error('Could not read cached decoy', error);
  }
  return undefined;
}

/** Calls the AI if the circuit breaker allows it, and reports how it went. */
async function tryGenerateDecoy(
  request: Request,
  url: URL,
  env: DecoyEnv,
  ctx: Pick<ExecutionContext, 'waitUntil'>,
  schema: DecoySchema,
  ai: Settings['ai'],
): Promise<Record<string, unknown> | undefined> {
  const breaker: BreakerSettings = { ...ai, leaseMs: ai.timeoutMs + LEASE_MARGIN_MS };
  const permit = await acquirePermit(env.AI_BREAKER, breaker);
  if (!permit) {
    return undefined;
  }
  let decoy: Record<string, unknown> | undefined;
  // Only errors and timeouts count against the AI. The visitor's path is in the
  // prompt, so counting bad replies would let a visitor open the breaker.
  let answered = false;
  try {
    const reply = await askForDecoy(request, url, env, schema, ai.timeoutMs);
    answered = true;
    decoy = parseReply(reply, schema);
    if (!decoy) {
      console.error('Workers AI returned a decoy that does not match the schema');
    }
  } catch (error) {
    console.error('Workers AI could not generate a decoy', error);
  }
  ctx.waitUntil(reportResult(env.AI_BREAKER, answered, permit, breaker));
  return decoy;
}

async function askForDecoy(
  request: Request,
  url: URL,
  env: DecoyEnv,
  schema: DecoySchema,
  timeoutMs: number,
): Promise<unknown> {
  return withTimeout(
    env.AI.run(DECOY_MODEL, {
      messages: [
        {
          role: 'system',
          content:
            'You are a deceptive API honeypot. Generate realistic-looking fake JSON data for the requested REST endpoint. Use exactly the fields you are given, and never leave one out. Output only valid raw JSON with no markdown fences or commentary.',
        },
        {
          role: 'user',
          content: `Endpoint: ${request.method} ${url.pathname}\nResponse shape: ${describeSchema(schema)}`,
        },
      ],
      max_tokens: 900,
    }, { signal: AbortSignal.timeout(timeoutMs) }),
    timeoutMs,
  );
}

/** Returns undefined unless the reply is JSON that matches the schema. */
function parseReply(
  reply: unknown,
  schema: DecoySchema,
): Record<string, unknown> | undefined {
  // Some models return JSON already parsed.
  const response = (reply as { response?: unknown } | null | undefined)?.response;
  const json =
    typeof response === 'string' ? normalizeJsonPayload(response) : JSON.stringify(response);
  return json ? matchSchema(JSON.parse(json), schema) : undefined;
}

export function normalizeJsonPayload(payload: string): string | undefined {
  const candidates = [
    payload,
    payload.replace(/^```(?:json)?\s*|\s*```$/gi, '').trim(),
  ];

  const objectStart = payload.indexOf('{');
  const objectEnd = payload.lastIndexOf('}');
  if (objectStart >= 0 && objectEnd > objectStart) {
    candidates.push(payload.slice(objectStart, objectEnd + 1));
  }

  for (const candidate of candidates) {
    if (isJsonObject(candidate)) {
      return candidate;
    }
  }
  return undefined;
}

function isJsonObject(payload: string): boolean {
  try {
    const parsed: unknown = JSON.parse(payload);
    return typeof parsed === 'object' && parsed !== null;
  } catch {
    return false;
  }
}
