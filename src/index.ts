import { isCanaryPath } from './canary';
import type { AiCircuitBreaker } from './circuit-breaker';
import { getDecoyPayload } from './decoy';
import { hasInjectionInBody, hasInjectionInUrl } from './injection';
import {
  ASSET_RATE_LIMIT,
  checkRate,
  clientKey,
  isAssetRequest,
  RATE_LIMIT,
  type RateLimiter,
} from './rate-limiter';

export { AiCircuitBreaker } from './circuit-breaker';
export { RateLimiter } from './rate-limiter';

export interface Env {
  AI: Ai;
  AI_BREAKER: DurableObjectNamespace<AiCircuitBreaker>;
  THREAT_KV: KVNamespace;
  RATE_LIMITER: DurableObjectNamespace<RateLimiter>;
  DB: D1Database;
  ASSETS: Fetcher;
  /** Protects the dashboard and its data. Without it, both stay closed. */
  DASHBOARD_PASSWORD?: string;
  ORIGIN_URL?: string;
  THREAT_THRESHOLD?: string;
  /** Set to "true" to label responses with X-Aegis-Action. */
  EXPOSE_ACTION_HEADER?: string;
}

interface RequestCf {
  asn?: number;
  botManagement?: {
    score?: number;
  };
  colo?: string;
  country?: string;
}

export interface ThreatAssessment {
  score: number;
  reasons: string[];
}

type CloudflareRequest = Request & {
  cf?: RequestCf;
};

const AUTOMATED_USER_AGENT =
  /aegis-demo|curl|python-requests|scrapy|sqlmap|nikto|httpclient/i;
const DEFAULT_THRESHOLD = 50;

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/' || url.pathname === '/_aegis/stats') {
      const denied = await requireDashboardLogin(request, env);
      if (denied) {
        return denied;
      }
      return url.pathname === '/'
        ? env.ASSETS.fetch(request)
        : handleStats(request, env);
    }

    const threshold = parseThreshold(env.THREAT_THRESHOLD);
    const assessment = await assessThreat(request, env, threshold);

    if (assessment.score < threshold) {
      return proxyToOrigin(request, env);
    }

    const decoyPayload = await getDecoyPayload(request, url, env, ctx);
    const cf = (request as CloudflareRequest).cf ?? {};
    const ip = request.headers.get('CF-Connecting-IP') ?? '127.0.0.1';

    ctx.waitUntil(
      env.DB.prepare(
        `INSERT INTO attack_logs
          (ip, country, asn, method, path, reason, threat_score, decoy_served)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
        .bind(
          ip,
          cf.country ?? 'XX',
          cf.asn ?? 0,
          request.method,
          url.pathname,
          assessment.reasons.join('; '),
          assessment.score,
          decoyPayload,
        )
        .run()
        .catch((error) => console.error('Could not log attack', error)),
    );

    return new Response(decoyPayload, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'X-Powered-By': 'Express',
        ...actionHeader(env, 'decoy'),
      },
    });
  },
};

/**
 * Adds up the signals, cheapest first. Reading the body and calling the rate
 * tracker's Durable Object are skipped once the score reaches the threshold.
 * Those requests are diverted either way, and aren't counted towards the rate.
 */
export async function assessThreat(
  request: Request,
  env: Pick<Env, 'RATE_LIMITER'>,
  threshold = DEFAULT_THRESHOLD,
): Promise<ThreatAssessment> {
  const url = new URL(request.url);
  const ua = request.headers.get('User-Agent') ?? '';
  const demoSignal = request.headers.get('X-Aegis-Demo') === '1';
  const cf = (request as CloudflareRequest).cf ?? {};
  const ip = request.headers.get('CF-Connecting-IP') ?? '127.0.0.1';
  let score = 0;
  const reasons: string[] = [];

  if (isCanaryPath(url.pathname)) {
    score += 80;
    reasons.push('Probed canary/restricted path');
  }

  if (!ua || AUTOMATED_USER_AGENT.test(ua)) {
    score += 50;
    reasons.push(`Automated User-Agent: ${ua || 'empty'}`);
  }

  if (demoSignal) {
    score += 50;
    reasons.push('Aegis demo signal');
  }

  if (hasInjectionInUrl(url)) {
    score += 90;
    reasons.push('Injection/Traversal signature in URL');
  }

  if (cf.botManagement?.score !== undefined && cf.botManagement.score < 30) {
    score += 30;
    reasons.push(`Cloudflare bot score: ${cf.botManagement.score}`);
  }

  if (score < threshold && (await hasInjectionInBody(request))) {
    score += 90;
    reasons.push('Injection/Traversal signature in body');
  }

  if (score < threshold) {
    const isAsset = isAssetRequest(request.method, url.pathname);
    const limit = isAsset ? ASSET_RATE_LIMIT : RATE_LIMIT;
    const key = isAsset ? `assets:${clientKey(ip)}` : clientKey(ip);
    const verdict = await checkRate(env.RATE_LIMITER, key, { limit });
    if (verdict === 'limited' || verdict === 'overloaded') {
      score += 60;
      reasons.push(
        verdict === 'limited'
          ? `Rate anomaly (over ${limit} req/min)`
          : 'Rate anomaly (tracker overloaded by this IP)',
      );
    }
  }

  return { score, reasons };
}

/** Off by default, because the label tells a client it is being deceived. */
function actionHeader(
  env: Env,
  action: 'decoy' | 'origin',
): Record<string, string> {
  return env.EXPOSE_ACTION_HEADER === 'true' ? { 'X-Aegis-Action': action } : {};
}

async function proxyToOrigin(request: Request, env: Env): Promise<Response> {
  if (!env.ORIGIN_URL) {
    const cf = (request as CloudflareRequest).cf ?? {};
    return Response.json(
      {
        ok: true,
        message: 'Legitimate request verified at Cloudflare Edge',
        edge_colo: cf.colo ?? 'LOCAL',
        data: {
          items: ['Public Catalog Item A', 'Public Catalog Item B'],
        },
      },
      { headers: actionHeader(env, 'origin') },
    );
  }

  const originUrl = new URL(request.url);
  const configuredOrigin = new URL(env.ORIGIN_URL);
  originUrl.protocol = configuredOrigin.protocol;
  originUrl.host = configuredOrigin.host;
  originUrl.username = configuredOrigin.username;
  originUrl.password = configuredOrigin.password;
  const originResponse = await fetch(new Request(originUrl, request));
  const response = new Response(originResponse.body, originResponse);
  for (const [name, value] of Object.entries(actionHeader(env, 'origin'))) {
    response.headers.set(name, value);
  }
  return response;
}

/** Returns the response that refuses the request, or undefined if it may pass. */
async function requireDashboardLogin(
  request: Request,
  env: Env,
): Promise<Response | undefined> {
  const headers = { 'Cache-Control': 'no-store' };
  if (!env.DASHBOARD_PASSWORD) {
    console.error('DASHBOARD_PASSWORD is not set, so the dashboard is closed');
    return new Response('Unavailable', { status: 503, headers });
  }
  const password = readBasicPassword(request.headers.get('Authorization'));
  if (
    password !== undefined &&
    (await secretsMatch(password, env.DASHBOARD_PASSWORD))
  ) {
    return undefined;
  }
  return new Response('Login required', {
    status: 401,
    headers: {
      ...headers,
      'WWW-Authenticate': 'Basic realm="Restricted", charset="UTF-8"',
    },
  });
}

/** Reads the password from HTTP Basic credentials. Any username is accepted. */
function readBasicPassword(header: string | null): string | undefined {
  const encoded = header?.match(/^Basic\s+(\S+)$/i)?.[1];
  if (!encoded) {
    return undefined;
  }
  try {
    const bytes = Uint8Array.from(atob(encoded), (char) => char.charCodeAt(0));
    const credentials = new TextDecoder().decode(bytes);
    const separator = credentials.indexOf(':');
    return separator < 0 ? undefined : credentials.slice(separator + 1);
  } catch {
    return undefined; // Not valid base64.
  }
}

/** Compares digests, so timing reveals neither the length nor the content. */
async function secretsMatch(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [left, right] = (
    await Promise.all(
      [a, b].map((text) => crypto.subtle.digest('SHA-256', encoder.encode(text))),
    )
  ).map((digest) => new Uint8Array(digest));
  return left.reduce((diff, byte, i) => diff | (byte ^ right[i]), 0) === 0;
}

async function handleStats(request: Request, env: Env): Promise<Response> {
  const headers = { 'Cache-Control': 'no-store' };
  if (request.method !== 'GET') {
    return Response.json(
      { error: 'Method not allowed' },
      { status: 405, headers: { ...headers, Allow: 'GET' } },
    );
  }

  const { results } = await env.DB.prepare(
    `SELECT id, timestamp, ip, country, asn, method, path, reason,
            threat_score, decoy_served
     FROM attack_logs
     ORDER BY id DESC
     LIMIT 25`,
  ).all<{ id: number }>();
  // Ids count up from 1 and rows are never deleted, so the newest id is the
  // all-time total. COUNT(*) would read the whole table on every poll.
  return Response.json(
    { status: 'active', total: results[0]?.id ?? 0, intercepted: results },
    { headers },
  );
}

function parseThreshold(value: string | undefined): number {
  if (!value) {
    return DEFAULT_THRESHOLD;
  }
  const threshold = Number.parseInt(value, 10);
  if (!Number.isFinite(threshold) || threshold < 0) {
    throw new Error(`Invalid THREAT_THRESHOLD: ${value}`);
  }
  return threshold;
}
