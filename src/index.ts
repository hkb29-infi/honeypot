import { handleLogin, handleLogout, isSignedIn, loginPage, NO_STORE } from './auth';
import { isCanaryPath } from './canary';
import type { AiCircuitBreaker } from './circuit-breaker';
import { getDecoyPayload } from './decoy';
import { hasInjectionInBody, hasInjectionInUrl } from './injection';
import { checkRate, clientKey, isAssetRequest, type RateLimiter } from './rate-limiter';
import { loadSettings, type Mode, type Settings } from './settings';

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

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext,
  ): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === '/_aegis' || url.pathname.startsWith('/_aegis/')) {
      return handleDashboard(request, url, env, ctx);
    }

    const settings = await loadSettings(env, ctx);
    const assessment = await assessThreat(request, env, settings);
    if (assessment.score < settings.threshold) {
      return proxyToOrigin(request, env);
    }
    if (settings.mode === 'shadow') {
      ctx.waitUntil(logAttack(request, url, env, assessment, 'shadow'));
      return proxyToOrigin(request, env);
    }

    const decoyPayload = await getDecoyPayload(request, url, env, ctx, settings.ai);
    ctx.waitUntil(logAttack(request, url, env, assessment, 'enforce', decoyPayload));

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
  mode: Mode,
  decoyServed = '',
): Promise<void> {
  const cf = (request as CloudflareRequest).cf ?? {};
  try {
    await env.DB.prepare(
      `INSERT INTO attack_logs
        (ip, country, asn, colo, request_id, method, path, reason, threat_score,
         mode, decoy_served)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
        mode,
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
 * The outcome is settled by then. Those requests aren't counted towards the rate.
 */
export async function assessThreat(
  request: Request,
  env: Pick<Env, 'RATE_LIMITER'>,
  { threshold, weights, rate }: Settings,
): Promise<ThreatAssessment> {
  const url = new URL(request.url);
  const ua = request.headers.get('User-Agent') ?? '';
  const botScore = (request as CloudflareRequest).cf?.botManagement?.score;
  let score = 0;
  const reasons: string[] = [];
  const add = (points: number, reason: string) => {
    if (points > 0) {
      score += points;
      reasons.push(reason);
    }
  };

  if (isCanaryPath(url.pathname)) {
    add(weights.canary, 'Probed canary/restricted path');
  }
  if (!ua || AUTOMATED_USER_AGENT.test(ua)) {
    add(weights.userAgent, `Automated User-Agent: ${ua || 'empty'}`);
  }
  if (request.headers.get('X-Aegis-Demo') === '1') {
    add(weights.demo, 'Aegis demo signal');
  }
  if (hasInjectionInUrl(url)) {
    add(weights.injection, 'Injection/Traversal signature in URL');
  }
  if (botScore !== undefined && botScore < 30) {
    add(weights.botScore, `Cloudflare bot score: ${botScore}`);
  }
  if (score < threshold && weights.injection > 0 && (await hasInjectionInBody(request))) {
    add(weights.injection, 'Injection/Traversal signature in body');
  }
  if (score < threshold && weights.rate > 0) {
    const ip = request.headers.get('CF-Connecting-IP') ?? '127.0.0.1';
    const isAsset = isAssetRequest(request.method, url.pathname);
    const limit = isAsset ? rate.assetLimit : rate.limit;
    const key = isAsset ? `assets:${clientKey(ip)}` : clientKey(ip);
    const verdict = await checkRate(env.RATE_LIMITER, key, { ...rate, limit });
    if (verdict === 'limited') {
      add(weights.rate, `Rate anomaly (over ${limit} req in ${rate.windowMs / 1_000}s)`);
    } else if (verdict === 'overloaded') {
      add(weights.rate, 'Rate anomaly (tracker overloaded by this IP)');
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
async function handleDashboard(
  request: Request,
  url: URL,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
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
      ? handleStats(request, env, ctx)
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

async function handleStats(
  request: Request,
  env: Env,
  ctx: ExecutionContext,
): Promise<Response> {
  if (request.method !== 'GET') {
    return Response.json(
      { error: 'Method not allowed' },
      { status: 405, headers: { ...NO_STORE, Allow: 'GET' } },
    );
  }

  const { mode } = await loadSettings(env, ctx);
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
    { status: 'active', mode, total: results[0]?.id ?? 0, intercepted: results },
    { headers: NO_STORE },
  );
}
