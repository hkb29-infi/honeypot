import { decodings, paramStrings, readBodyStrings } from './request-text';

/**
 * SQL signatures, matched after comments and whitespace are reduced to single
 * spaces. Each needs SQL syntax around the keyword, because words like "select",
 * "drop" and "union" are normal in prose.
 *
 * Quantifiers are bounded or can't overlap, so a hostile value can't make
 * matching slow.
 */
const SQL_SIGNATURES = [
  // Quote breakout and comparison: ' OR 1=1, ') OR ('1'='1, " AND "a" LIKE "a
  /['"`]\)* ?(?:or|and|xor|\|\||&&) ?\(* ?(?:not )?['"`]?[\w.@]*['"`]?\)* ?(?:=|<|>|!=|like ['"%])/i,
  // The same with the rest commented out: ' OR true--
  /['"`]\)* ?(?:or|and) ?\(*(?:\d+|true|not \w+)\)* ?(?:--|#)/i,
  // Quote breakout into a function or subquery: ' AND ASCII(SUBSTR(...
  /['"`\d]\)* ?(?:or|and|\|\||&&) ?\(*(?:exists|ascii|ord|substr|substring|length|char|if|sleep|benchmark) ?\(/i,
  /['"`\d]\)* ?(?:or|and|\|\||&&) ?\(+ ?select /i,
  // Tautologies without a breakout: 1 OR 1=1, 1 AND 1=2, 1 OR 'a'='a'
  /\bor \(*\d+\)* ?(?:=|<|>|like) ?\(*\d/i,
  /\band \(*(?:1 ?= ?\d|(\d+) ?= ?\1\b)/i,
  /\b(?:or|and) ?(['"])([^'"]{0,20})\1 ?= ?\1\2/i,
  /\bhaving \d+ ?= ?\d/i,
  // UNION SELECT, either after a value that it escapes from or before columns
  /['"`\d)] ?union (?:all |distinct )?\(* ?select\b/i,
  /\bunion (?:all |distinct )?\(* ?select (?:null\b|\d|\*|@@|['"]|[\w.]+ ?[,(])/i,
  /\bunion all \(* ?select\b/i,
  /^union (?:distinct )?select\b/i,
  // Column count probes: 1' ORDER BY 5--
  /['"`\d]\)* order by \d+ ?(?:--|#|$)/i,
  // Stacked statements: 1; DROP TABLE users
  /; ?(?:drop|truncate|alter|create) (?:table|database|schema)\b/i,
  /; ?(?:insert into [\w."`]+ ?(?:\(|values|select)|delete from [\w."`]+ ?(?:where|;|--|$))/i,
  /; ?update [\w."`]+ set [\w."`]+ ?=/i,
  /; ?(?:select (?:\*|\w+ ?\()|exec(?:ute)? (?:xp_|sp_|immediate)|shutdown ?(?:;|--|$))/i,
  /\bdrop (?:table|database) [\w."`]+ ?(?:;|--)/i,
  // Functions and tables that only matter to an attacker
  /(?:\b(?:or|and|select)|[,'"`|=(+*]) ?\(*sleep ?\( ?\d/i,
  /\bwaitfor delay ['"]|\bpg_sleep ?\( ?\d|\bbenchmark ?\( ?\d+ ?,/i,
  /\b(?:extractvalue|updatexml|load_file|xp_cmdshell) ?\(|\bexec(?:ute)? (?:master\.\.)?xp_cmdshell\b/i,
  /\binto (?:outfile|dumpfile) ['"]/i,
  /\bfrom (?:information_schema\.|sqlite_master\b|pg_catalog\.|sysobjects\b)/i,
];

/** A comment that cuts off the rest of the query: admin'--, 1' #, x')-- - */
const TRAILING_COMMENT = /(['"`])\)* ?;? ?(?:--|#|\/\*)[ +-]*$/;
const NUMERIC_COMMENT = /^\d+\)* ?;? ?--[ +-]*$/;

/** A whole value that names a sensitive file: /etc/passwd, file:///etc/shadow */
const SENSITIVE_FILE =
  /^(?:file:\/\/|php:\/\/|[a-z]:)?[/\\]*(?:etc[/\\]+(?:passwd|shadow|group|hosts|sudoers)|proc[/\\]+self[/\\]+\w+|windows[/\\]+(?:win\.ini|system32\S*))$|^php:\/\/(?:filter|input)\b/i;
const TRAVERSAL = /\.\.;?[/\\]/;
/** In a body, a single ../ is common in text, such as a relative link. */
const DEEP_TRAVERSAL =
  /(?:\.\.;?[/\\]+){2}|\.\.;?[/\\]+(?:etc|proc|windows|\.env)\b/i;

/** Skips values without a character or word that any signature needs. */
const WORTH_CHECKING = /['"`;=<>()#|/\\\0]|--|union|select|from/i;

type Source = 'path' | 'query' | 'body';

/** Checks the path and the query names and values. */
export function hasInjectionInUrl(url: URL): boolean {
  const path = decodings(url.pathname);
  return (
    path.some((text) => isInjection(text, 'path')) ||
    // A payload can also be one segment: /items/1'--/reviews
    url.pathname.split('/').some((part) => matches(part, 'path')) ||
    // URLSearchParams has already decoded once.
    paramStrings(url.searchParams).some((text) => matches(text, 'query', 1))
  );
}

/** Checks a JSON or form body, without using up the request. */
export async function hasInjectionInBody(request: Request): Promise<boolean> {
  try {
    return (await readBodyStrings(request)).some((text) => matches(text, 'body', 1));
  } catch (error) {
    // The upload broke off, so forwarding it would fail as well.
    console.error('Could not read the request body', error);
    return false;
  }
}

function matches(text: string, source: Source, passesDone = 0): boolean {
  return decodings(text, passesDone).some((form) => isInjection(form, source));
}

function isInjection(raw: string, source: Source): boolean {
  if (!WORTH_CHECKING.test(raw)) {
    return false;
  }
  if (
    (source === 'body' ? DEEP_TRAVERSAL : TRAVERSAL).test(raw) ||
    SENSITIVE_FILE.test(raw.trim()) ||
    (source !== 'body' && raw.includes('\0'))
  ) {
    return true;
  }
  // A number with a stray quote is the usual first probe. In a body it can be a
  // height, such as 6'.
  if (source !== 'body' && /^\d+'\s*$/.test(raw)) {
    return true;
  }

  const sql = raw
    .replace(/\/\*(?!!)[^*]{0,200}\*\//g, ' ')
    // MySQL runs the content of /*!50000 ... */ comments.
    .replace(/\/\*!\d*|\*\//g, ' ')
    .replace(/[\s\0]+/g, ' ')
    .trim();
  if (NUMERIC_COMMENT.test(sql) || SQL_SIGNATURES.some((signature) => signature.test(sql))) {
    return true;
  }
  // The quote before the comment has to be unpaired, unlike in: the 'best' --
  const quote = TRAILING_COMMENT.exec(sql)?.[1];
  return quote !== undefined && sql.split(quote).length % 2 === 0;
}
