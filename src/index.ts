import { handleLogin, handleLogout, isSignedIn, loginPage, NO_STORE } from './auth';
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

    if (url.pathname === '/_aegis' || url.pathname.startsWith('/_aegis/')) {
      return handleDashboard(request, url, env);
    }

    const threshold = parseThreshold(env.THREAT_THRESHOLD);
    const assessment = await assessThreat(request, env, threshold);

    if (assessment.score < threshold) {
      return proxyToOrigin(request, env);
    }

    const decoyPayload = await getDecoyPayload(request, url, env, ctx);
    ctx.waitUntil(logAttack(request, url, env, assessment, decoyPayload));

    return new Response(decoyPayload, {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
      },
    });
  },
};

async function logAttack(
  request: Request,
  url: URL,
  env: Env,
  assessment: ThreatAssessment,
  decoyServed: string,
): Promise<void> {
  const cf = (request as CloudflareRequest).cf ?? {};
  try {
    await env.DB.prepare(
      `INSERT INTO attack_logs
        (ip, country, asn, colo, request_id, method, path, reason, threat_score,
         decoy_served)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        request.headers.get('CF-Connecting-IP') ?? '127.0.0.1',
        cf.country ?? 'XX',
        cf.asn ?? 0,
        cf.colo ?? null,
        request.headers.get('CF-Ray'),
        request.method,
        url.pathname,
        assessment.reasons.join('; '),
        assessment.score,
        decoyServed,
      )
      .run();
  } catch (error) {
    console.error('Could not log attack', error);
  }
}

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

async function proxyToOrigin(request: Request, env: Env): Promise<Response> {
  if (!env.ORIGIN_URL) {
    const cf = (request as CloudflareRequest).cf ?? {};
    return Response.json({
      ok: true,
      message: 'Legitimate request verified at Cloudflare Edge',
      edge_colo: cf.colo ?? 'LOCAL',
      data: {
        items: ['Public Catalog Item A', 'Public Catalog Item B'],
      },
    });
  }

  const originUrl = new URL(request.url);
  const configuredOrigin = new URL(env.ORIGIN_URL);
  originUrl.protocol = configuredOrigin.protocol;
  originUrl.host = configuredOrigin.host;
  originUrl.username = configuredOrigin.username;
  originUrl.password = configuredOrigin.password;
  return fetch(new Request(originUrl, request));
}

/** Serves the dashboard. Nothing under /_aegis/ is scored or sent to the origin. */
async function handleDashboard(request: Request, url: URL, env: Env): Promise<Response> {
  switch (url.pathname) {
    case '/_aegis':
      return Response.redirect(new URL('/_aegis/', url).toString(), 308);
    case '/_aegis/login':
      return handleLogin(request, env);
    case '/_aegis/logout':
      return handleLogout(request);
  }

  const signedIn = await isSignedIn(request, env);
  if (url.pathname === '/_aegis/stats') {
    return signedIn
      ? handleStats(request, env)
      : Response.json({ error: 'Unauthorized' }, { status: 401, headers: NO_STORE });
  }
  if (!signedIn) {
    return loginPage();
  }
  if (url.pathname !== '/_aegis/') {
    return new Response('Not found', { status: 404, headers: NO_STORE });
  }
  const page = await env.ASSETS.fetch(new URL('/', url));
  const response = new Response(page.body, page);
  response.headers.set('Cache-Control', 'no-store');
  response.headers.set('X-Frame-Options', 'DENY');
  return response;
}

async function handleStats(request: Request, env: Env): Promise<Response> {
  if (request.method !== 'GET') {
    return Response.json(
      { error: 'Method not allowed' },
      { status: 405, headers: { ...NO_STORE, Allow: 'GET' } },
    );
  }

  const { results } = await env.DB.prepare(
    `SELECT id, timestamp, ip, country, asn, colo, request_id, method, path,
            reason, threat_score, mode, decoy_served
     FROM attack_logs
     ORDER BY id DESC
     LIMIT 25`,
  ).all<{ id: number }>();
  // Ids count up from 1 and rows are never deleted, so the newest id is the
  // all-time total. COUNT(*) would read the whole table on every poll.
  return Response.json(
    { status: 'active', total: results[0]?.id ?? 0, intercepted: results },
    { headers: NO_STORE },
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
