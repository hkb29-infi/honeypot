import { checkRate, clientKey, type RateLimiter } from './rate-limiter';
import { readBodyPrefix } from './request-text';

interface AuthEnv {
  /** Protects the dashboard and its data. Without it, both stay closed. */
  DASHBOARD_PASSWORD?: string;
  RATE_LIMITER: DurableObjectNamespace<RateLimiter>;
}

export const NO_STORE = { 'Cache-Control': 'no-store' };

const COOKIE = '__Secure-session';
const COOKIE_ATTRIBUTES = 'HttpOnly; Secure; SameSite=Strict; Path=/_aegis/';
const SESSION_SECONDS = 8 * 60 * 60;
const TOKEN_VERSION = 'v1';
/** Keeps this signature from being valid for any other use of the password. */
const TOKEN_DOMAIN = `aegis-edge/dashboard-session/${TOKEN_VERSION}`;
const LOGIN_RATE = { limit: 5, windowMs: 5 * 60_000, timeoutMs: 2_000 };
const MAX_LOGIN_BYTES = 4_096;

/** Checks the session cookie, or a bearer token from a scripted login. */
export async function isSignedIn(request: Request, env: AuthEnv): Promise<boolean> {
  const password = configuredPassword(env);
  if (!password) {
    return false;
  }
  const bearer = request.headers.get('Authorization')?.match(/^Bearer +(\S+)$/i)?.[1];
  const token = bearer ?? readCookie(request.headers.get('Cookie'));
  return token !== undefined && (await verifyToken(token, password));
}

/**
 * Handles a login attempt from the form, or from a script that asks for JSON.
 * Every attempt is counted before the password is looked at. When the counter
 * can't be reached, nobody gets in, because guesses would be unlimited.
 */
export async function handleLogin(request: Request, env: AuthEnv): Promise<Response> {
  const wantsJson = /\bapplication\/json\b/.test(request.headers.get('Accept') ?? '');
  const refuse = (status: number, message: string, headers?: Record<string, string>) =>
    wantsJson
      ? Response.json({ error: message }, { status, headers: { ...NO_STORE, ...headers } })
      : loginPage(status, message, headers);

  if (request.method !== 'POST') {
    return refuse(405, 'Method not allowed', { Allow: 'POST' });
  }
  const password = configuredPassword(env);
  if (!password) {
    return refuse(401, 'Sign-in is unavailable');
  }
  const ip = request.headers.get('CF-Connecting-IP') ?? '127.0.0.1';
  const verdict = await checkRate(env.RATE_LIMITER, `login:${clientKey(ip)}`, LOGIN_RATE);
  if (verdict === 'unavailable') {
    return refuse(503, 'Try again in a moment');
  }
  if (verdict !== 'ok') {
    return refuse(429, 'Too many attempts. Try again in a few minutes', {
      'Retry-After': String(LOGIN_RATE.windowMs / 1_000),
    });
  }

  const { text } = await readBodyPrefix(request, MAX_LOGIN_BYTES);
  const attempt = new URLSearchParams(text).get('password');
  if (!attempt || !(await secretsMatch(attempt, password))) {
    return refuse(401, 'Wrong password');
  }

  const expiresAt = Math.floor(Date.now() / 1_000) + SESSION_SECONDS;
  const token = await createToken(password, expiresAt);
  if (wantsJson) {
    return Response.json({ token, expires_at: expiresAt }, { headers: NO_STORE });
  }
  return new Response(null, {
    status: 303,
    headers: {
      ...NO_STORE,
      Location: '/_aegis/',
      'Set-Cookie': `${COOKIE}=${token}; Max-Age=${SESSION_SECONDS}; ${COOKIE_ATTRIBUTES}`,
    },
  });
}

export function handleLogout(request: Request): Response {
  if (request.method !== 'POST') {
    return loginPage(405, 'Method not allowed', { Allow: 'POST' });
  }
  return new Response(null, {
    status: 303,
    headers: {
      ...NO_STORE,
      Location: '/_aegis/',
      'Set-Cookie': `${COOKIE}=; Max-Age=0; ${COOKIE_ATTRIBUTES}`,
    },
  });
}

/** Names no product, because anyone can open it. */
export function loginPage(
  status = 401,
  message = '',
  headers: Record<string, string> = {},
): Response {
  return new Response(
    `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Sign in</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 16px/1.5 system-ui, sans-serif; display: grid; place-items: center; min-height: 100vh; margin: 0; }
  form { display: grid; gap: 12px; width: min(300px, 90vw); }
  input, button { font: inherit; padding: 8px 10px; }
  p { margin: 0; min-height: 1.5em; }
</style>
</head>
<body>
<form method="post" action="/_aegis/login">
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
  <button>Sign in</button>
  <p role="alert">${message}</p>
</form>
</body>
</html>`,
    {
      status,
      headers: {
        ...NO_STORE,
        'Content-Type': 'text/html; charset=utf-8',
        'X-Frame-Options': 'DENY',
        ...headers,
      },
    },
  );
}

/** Treats an unset, empty or blank password as not configured. */
function configuredPassword(env: AuthEnv): string | undefined {
  if (env.DASHBOARD_PASSWORD?.trim()) {
    return env.DASHBOARD_PASSWORD;
  }
  console.error('DASHBOARD_PASSWORD is not set, so the dashboard is closed');
  return undefined;
}

function readCookie(header: string | null): string | undefined {
  return header
    ?.split(';')
    .map((pair) => pair.trim())
    .find((pair) => pair.startsWith(`${COOKIE}=`))
    ?.slice(COOKIE.length + 1);
}

/** version.expiry.nonce.signature. Changing the password ends every session. */
async function createToken(password: string, expiresAt: number): Promise<string> {
  const payload = `${TOKEN_VERSION}.${expiresAt}.${crypto.randomUUID()}`;
  const signature = await crypto.subtle.sign('HMAC', await signingKey(password), signed(payload));
  const hex = [...new Uint8Array(signature)]
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
  return `${payload}.${hex}`;
}

async function verifyToken(token: string, password: string): Promise<boolean> {
  const match = /^(v1\.(\d{1,12})\.[0-9a-f-]{36})\.([0-9a-f]{64})$/.exec(token);
  if (!match || Number(match[2]) * 1_000 <= Date.now()) {
    return false;
  }
  const signature = Uint8Array.from(match[3].match(/../g)!, (hex) => Number.parseInt(hex, 16));
  // verify() compares in constant time.
  return crypto.subtle.verify('HMAC', await signingKey(password), signature, signed(match[1]));
}

function signed(payload: string) {
  return new TextEncoder().encode(`${TOKEN_DOMAIN}\n${payload}`);
}

function signingKey(password: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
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
