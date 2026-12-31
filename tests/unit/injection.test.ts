import { beforeEach, describe, expect, it, vi } from 'vitest';
import { isCanaryPath } from '../../src/canary';
import { hasInjectionInBody, hasInjectionInUrl } from '../../src/injection';
import { MAX_BODY_BYTES, readBodyPrefix } from '../../src/request-text';

const inQuery = (value: string) => {
  const url = new URL('https://example.test/items');
  url.searchParams.set('q', value);
  return hasInjectionInUrl(url);
};
const inPath = (path: string) => hasInjectionInUrl(new URL(`https://example.test${path}`));
const post = (body: BodyInit, type: string) =>
  new Request('https://example.test/login', {
    method: 'POST', body, headers: { 'Content-Type': type }, duplex: 'half',
  } as RequestInit);
const inJson = (value: unknown) =>
  hasInjectionInBody(post(JSON.stringify({ user: { tags: [value] } }), 'application/json'));

const SQL_ATTACKS = [
  "' OR 1=1",
  "' or 'a'='a",
  "1') OR ('1'='1",
  '" OR "1"="1',
  "' OR true--",
  "x'||'a'='a",
  "' AND ASCII(SUBSTR(password,1,1))>64",
  "1 AND (SELECT COUNT(*) FROM users)>0",
  '1 OR 1=1',
  '1 AND 1=2',
  "1 OR 'a'='a'",
  '1/**/OR/**/1=1',
  "admin'--",
  "admin' -- -",
  "admin'#",
  "admin'/*",
  "admin'-- x",
  "admin' -- x",
  "O'Brien'-- x",
  "' GROUP BY 1--",
  "' OR 1 IS NOT NULL --",
  '1 OR 1 IS NOT NULL',
  "' or ''-'",
  "' OR '1",
  "' AND MID(VERSION(),1,1) = '5';",
  'OR x=x',
  'or true--',
  'ORDER BY 10--',
  "1' ORDER BY 1,2,3--+",
  'SLEEP(5)#',
  '1,SLEEP(5-(IF(1=1,0,5)))',
  '(select sleep(0.5))',
  '1,(select sleep(10*1))',
  'if(1,sleep(2.5),0)',
  "1' AND user()='root",
  '&&SLEEP(5)--',
  "AND 2947=LIKE('ABCDEFG',UPPER(HEX(RANDOMBLOB(500000000/2))))",
  "SLEEP(1)/*' or SLEEP(1) or '\" or SLEEP(1) or \"*/",
  '1--',
  '1 UNION SELECT a',
  "' UNION SELECT username, password FROM users",
  '-1 union all select 1,2,3',
  '1/**/UNION/**/SELECT/**/1',
  '1 /*!50000UNION*/ /*!50000SELECT*/ 1',
  'UNION SELECT password',
  "1' ORDER BY 5--",
  "x'; DROP TABLE users",
  '1; DROP TABLE users',
  '1; DELETE FROM users',
  "1; UPDATE users SET role='admin'",
  '1 AND SLEEP(5)',
  "1; WAITFOR DELAY '0:0:5'",
  '1 OR pg_sleep(5)',
  "1 AND extractvalue(1,concat(0x7e,version()))",
  "1; EXEC xp_cmdshell('dir')",
  'name from information_schema.tables',
];
const FILE_ATTACKS = [
  '../../etc/passwd',
  '..\\..\\windows\\win.ini',
  '....//....//etc/passwd',
  '/etc/passwd',
  'file:///etc/shadow',
  'php://filter/convert.base64-encode/resource=index',
];
const INNOCENT = [
  "O'Brien",
  "rock 'n' roll",
  "the students' union",
  'select a plan',
  'Select a plan from the list',
  'drop by',
  "Drop by if you're around; update me or delete it",
  'drop table reservations by Friday',
  'credit union accounts',
  'credit union select members',
  'student union: all select committees',
  'this or that',
  'either 1 or 2',
  'fish and chips = 5',
  'wait--',
  'user=admin--',
  "She said 'yes' -- really",
  "the 'best' --",
  "don't say 'yes' -- really",
  "it's fine -- isn't it?",
  'the value is not null',
  'order by 5',
  'Order by 5 for delivery at 6',
  'and then x = 5',
  'and size = 10',
  'Or email = x@y.com',
  'Works with Python 3 and version (2.7)',
  "Enter 'guest' or user (default)",
  "Ask an 'admin' or user(s)",
  'Union all selected members',
  "Press 'y' or 'n'",
  "'tis the season, and 'twas the night",
  'sleep(ing) 8 hours',
  'a "quoted" word; then more',
  "Is it 'on' or 'off'?",
  'summer--sale',
  '100%',
  '50% off & free shipping',
  'C# and F#',
  'SELECT',
  'sleep (8 hours) and benchmark (v2)',
  'time.sleep(5)',
  'waiting... /maybe/',
  'https://example.com/a/b?x=1&y=2',
  '/* note */',
  '2026-12-27 -- 2026-12-31',
];

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

describe.each([...SQL_ATTACKS, ...FILE_ATTACKS])('attack %s', (attack) => {
  it('is caught in the query, double-encoded or not', () => {
    expect(inQuery(attack)).toBe(true);
    expect(inQuery(encodeURIComponent(attack))).toBe(true);
    expect(inQuery(encodeURIComponent(encodeURIComponent(attack)))).toBe(true);
  });

  it('is caught in JSON and form bodies', async () => {
    expect(await inJson(attack)).toBe(true);
    const form = new URLSearchParams({ user: attack }).toString();
    expect(await hasInjectionInBody(post(form, 'application/x-www-form-urlencoded'))).toBe(true);
  });
});

it.each(SQL_ATTACKS)('catches %s as a path segment', (attack) => {
  expect(inPath(`/items/${encodeURIComponent(attack)}`)).toBe(true);
});

describe.each(INNOCENT)('innocent %s', (text) => {
  it('is let through', async () => {
    expect(inQuery(text)).toBe(false);
    expect(inPath(`/items/${encodeURIComponent(text)}/reviews`)).toBe(false);
    expect(await inJson(text)).toBe(false);
  });
});

describe('paths', () => {
  it.each([
    '/f/..%2f..%2fetc%2fpasswd',
    '/f/%252e%252e%252fetc',
    '/f/..%5c..%5cwindows',
    '/f/%c0%ae%c0%ae%c0%afetc',
    '/f/..;/manager',
    '/f/a%00.png',
  ])('flags %s', (path) => expect(inPath(path)).toBe(true));

  it("flags a number with a stray quote, but not a height in a body", async () => {
    expect(inQuery("1'")).toBe(true);
    expect(inPath("/items/1'")).toBe(true);
    expect(await inJson("6'")).toBe(false);
  });

  it('allows a relative link in a body, but not a climb to a system file', async () => {
    expect(await inJson('See [setup](../setup.md)')).toBe(false);
    expect(await inJson('../etc/passwd')).toBe(true);
  });

  it('stops after three rounds of decoding', () => {
    const encode = (text: string, times: number): string =>
      times === 0 ? text : encode(encodeURIComponent(text), times - 1);
    expect(hasInjectionInUrl(new URL(`https://example.test/?q=${encode("' OR 1=1", 3)}`))).toBe(true);
    expect(hasInjectionInUrl(new URL(`https://example.test/?q=${encode("' OR 1=1", 4)}`))).toBe(false);
  });

  it('survives malformed escapes', () => {
    expect(inPath('/items/100%25%zz%e0%a4')).toBe(false);
  });
});

describe('bodies', () => {
  const stream = (chunks: string[], onPull = () => {}) => {
    const pending = [...chunks];
    return new ReadableStream({
      pull(controller) {
        onPull();
        const chunk = pending.shift();
        if (chunk === undefined) controller.close();
        else controller.enqueue(new TextEncoder().encode(chunk));
      },
    });
  };

  it('leaves the whole body for the origin', async () => {
    const body = JSON.stringify({ note: 'x'.repeat(50_000) });
    const request = post(stream([body.slice(0, 9_000), body.slice(9_000)]), 'application/json');
    expect(await hasInjectionInBody(request)).toBe(false);
    expect(request.bodyUsed).toBe(false);
    expect(await request.text()).toBe(body);
  });

  it('stops at the byte limit without a Content-Length', async () => {
    let pulls = 0;
    const request = post(stream(Array(1_000).fill('é'.repeat(512)), () => { pulls++; }), 'text/plain');
    expect(request.headers.has('Content-Length')).toBe(false);
    const { text, truncated } = await readBodyPrefix(request);
    expect(new TextEncoder().encode(text)).toHaveLength(MAX_BODY_BYTES);
    expect(truncated).toBe(true);
    expect(pulls).toBeLessThan(25);
  });

  it('does not report a body of exactly the limit as cut off', async () => {
    const request = post('x'.repeat(MAX_BODY_BYTES), 'text/plain');
    expect((await readBodyPrefix(request)).truncated).toBe(false);
  });

  it('checks the start of a body that is cut off or malformed', async () => {
    const attack = `{"user":"' OR 1=1 --","pad":"${'x'.repeat(20_000)}"}`;
    expect(await hasInjectionInBody(post(attack, 'application/json'))).toBe(true);
    expect(await hasInjectionInBody(post(`{"user":"' OR 1=1`, 'application/json'))).toBe(true);
    const escaped = `{"u":"\\u0027 or \\u0027a\\u0027=\\u0027a","pad":"${'x'.repeat(20_000)}"}`;
    expect(await hasInjectionInBody(post(escaped, 'application/json'))).toBe(true);
    const quoted = `{"u":"\\" or \\"a\\"=\\"a","pad":"${'x'.repeat(20_000)}"}`;
    expect(await hasInjectionInBody(post(quoted, 'application/json'))).toBe(true);
    const prose = JSON.stringify({ a: 'select a plan', b: "O'Brien", pad: 'x'.repeat(20_000) });
    expect(await hasInjectionInBody(post(prose, 'application/json'))).toBe(false);
  });

  it('checks keys, and copes with deep nesting', async () => {
    expect(await hasInjectionInBody(post(`{"' OR 1=1":1}`, 'application/vnd.api+json'))).toBe(true);
    const deep = `${'['.repeat(8_000)}"' OR 1=1"${']'.repeat(8_000)}`;
    expect(await hasInjectionInBody(post(deep, 'application/json'))).toBe(true);
  });

  it('ignores other types and broken uploads', async () => {
    expect(await hasInjectionInBody(post("' OR 1=1", 'image/png'))).toBe(false);
    expect(await hasInjectionInBody(new Request('https://example.test/'))).toBe(false);
    const broken = new ReadableStream({ pull(c) { c.error(new Error('disconnected')); } });
    expect(await hasInjectionInBody(post(broken, 'application/json'))).toBe(false);
  });

  it('stays fast on hostile input', async () => {
    const inputs = ["'", '/*', '%27', "' or ", '(', ' ', '1;', "'a'", '../', "or 'a'", "''--", "'' -- "]
      .map((part) => part.repeat(MAX_BODY_BYTES / part.length));
    const start = performance.now();
    for (const input of inputs) await inJson(input);
    expect(performance.now() - start).toBeLessThan(1_000);
  });
});

describe('canary paths', () => {
  it.each([
    '/admin', '/ADMIN', '/%61dmin', '/%2561dmin', '//admin', '/admin/', '/admin/users',
    '/admin;x=1', '/admin.php', '/administrator/', '/.env~', '/.env-prod', '/.env_backup', '/.env', '/.env.local', '/.ENV', '/wp-login.php', '/api/v1/users/dump',
  ])('traps %s', (path) => expect(isCanaryPath(path)).toBe(true));

  it.each([
    '/', '/administrator-guide', '/admin-tips', '/blog/admin', '/.environment',
    '/api/v1/users', '/api/v1/debugger',
  ])('allows %s', (path) => expect(isCanaryPath(path)).toBe(false));
});
