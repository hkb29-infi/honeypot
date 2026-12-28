import {
  describeSchema,
  inferDecoySchema,
  matchSchema,
  synthesizeDecoy,
  type DecoySchema,
} from './decoy-schema';

export const DECOY_MODEL = '@cf/meta/llama-4-scout-17b-16e-instruct';
const DECOY_CACHE_VERSION = 'v3';
const DECOY_CACHE_SECONDS = 600;
const AI_TIMEOUT_MS = 8_000;

interface DecoyEnv {
  AI: Ai;
  THREAT_KV: KVNamespace;
}

/**
 * Returns fake JSON for the probed endpoint, and never throws. The AI writes
 * the data. If it fails, takes too long or doesn't match the endpoint's schema,
 * the same schema is filled in deterministically instead.
 */
export async function getDecoyPayload(
  request: Request,
  url: URL,
  env: DecoyEnv,
  ctx: Pick<ExecutionContext, 'waitUntil'>,
): Promise<string> {
  const endpoint = `${request.method}:${url.pathname}`;
  const cacheKey = `decoy:${DECOY_CACHE_VERSION}:${endpoint}`;
  try {
    const cached = await env.THREAT_KV.get(cacheKey);
    if (cached) {
      return cached;
    }
  } catch (error) {
    console.error('Could not read cached decoy', error);
  }

  const schema = inferDecoySchema(url.pathname);
  let decoy: Record<string, unknown> | undefined;
  try {
    decoy = await generateDecoy(request, url, env, schema);
    if (!decoy) {
      console.error('Workers AI returned a decoy that does not match the schema');
    }
  } catch (error) {
    console.error('Workers AI could not generate a decoy', error);
  }

  const payload = JSON.stringify(decoy ?? synthesizeDecoy(schema, endpoint));
  // Fallbacks are cached too, so repeat probes keep seeing the same data.
  ctx.waitUntil(
    env.THREAT_KV.put(cacheKey, payload, {
      expirationTtl: DECOY_CACHE_SECONDS,
    }).catch((error) => console.error('Could not cache decoy', error)),
  );
  return payload;
}

async function generateDecoy(
  request: Request,
  url: URL,
  env: DecoyEnv,
  schema: DecoySchema,
): Promise<Record<string, unknown> | undefined> {
  const aiResponse = await withTimeout(
    env.AI.run(DECOY_MODEL, {
      messages: [
        {
          role: 'system',
          content:
            'You are a deceptive API honeypot. Generate realistic-looking fake JSON data for the requested REST endpoint. Use exactly the fields you are given, and never leave one out. Output only valid raw JSON with no markdown fences or commentary.',
        },
        {
          role: 'user',
          content: `Endpoint: ${request.method} ${url.pathname}${url.search}\nResponse shape: ${describeSchema(schema)}`,
        },
      ],
      max_tokens: 900,
    }),
    AI_TIMEOUT_MS,
  );

  // Some models return JSON already parsed.
  const response: unknown =
    'response' in aiResponse ? aiResponse.response : undefined;
  const json =
    typeof response === 'string'
      ? normalizeJsonPayload(response)
      : JSON.stringify(response);
  return json ? matchSchema(JSON.parse(json), schema) : undefined;
}

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`Timed out after ${ms} ms`)), ms);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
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
