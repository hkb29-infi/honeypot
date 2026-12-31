/**
 * The real Worker with a simulated Workers AI, for `npm run bench`. The client
 * picks its IP and how the AI behaves with x-bench-* headers, and the response
 * says what the request used.
 */
import { inferDecoySchema, synthesizeDecoy } from '../src/decoy-schema';
import worker, { type Env } from '../src/index';
import { SETTINGS_KEY } from '../src/settings';

export { AiCircuitBreaker, RateLimiter } from '../src/index';

interface BenchEnv extends Env {
  BENCH_SETTINGS: string;
}

export default {
  async fetch(request: Request, env: BenchEnv, ctx: ExecutionContext): Promise<Response> {
    const headers = new Headers(request.headers);
    headers.set('CF-Connecting-IP', headers.get('x-bench-ip') ?? '192.0.2.1');
    const aiMode = headers.get('x-bench-ai') ?? '0';
    headers.delete('x-bench-ip');
    headers.delete('x-bench-ai');

    const used = { ai: 0, kv: 'none' };
    const response = await worker.fetch(
      new Request(request, { headers }),
      { ...env, AI: simulatedAi(aiMode, used), THREAT_KV: watchedKv(env, used) },
      ctx,
    );
    const result = new Response(response.body, response);
    result.headers.set('x-bench-ai-calls', String(used.ai));
    result.headers.set('x-bench-kv', used.kv);
    return result;
  },
};

/** Fails if mode is "error". Otherwise mode is the delay in milliseconds. */
function simulatedAi(mode: string, used: { ai: number }): Ai {
  const run = async (_model: string, input: { messages: { content: string }[] }) => {
    used.ai += 1;
    if (mode === 'error') {
      throw new Error('Simulated Workers AI error');
    }
    await new Promise((resolve) => setTimeout(resolve, Number(mode)));
    const [, method, path] = /^Endpoint: (\S+) (\S+)/.exec(input.messages[1].content) ?? [];
    const decoy = synthesizeDecoy(inferDecoySchema(path), `simulated:${method}:${path}`);
    return { response: JSON.stringify(decoy) };
  };
  return { run } as unknown as Ai;
}

/** The real local KV, except that the settings come from the harness. */
function watchedKv(env: BenchEnv, used: { kv: string }): KVNamespace {
  const kv = env.THREAT_KV;
  return {
    async get(key: string) {
      if (key === SETTINGS_KEY) {
        return env.BENCH_SETTINGS;
      }
      const value = await kv.get(key);
      used.kv = value === null ? 'miss' : 'hit';
      return value;
    },
    put: kv.put.bind(kv),
  } as unknown as KVNamespace;
}
