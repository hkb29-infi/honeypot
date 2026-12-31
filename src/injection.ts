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
  /['"`]\)* ?(?:or|and|xor|\|\||&&) ?\(* ?(?:not )?['"`]?[\w.@]*['"`]?\)* ?(?:=|<|>|!=|like ['"%]|is (?:not )?null\b)/i,
  // The same with the rest commented out: ' OR true--
  /['"`]\)* ?(?:or|and) ?\(*(?:\d+|true|not \w+)\)* ?(?:--|#)/i,
  // Quote breakout into a function or subquery: ' AND ASCII(SUBSTR(...
  /['"`\d]\)* ?(?:or|and|\|\||&&) ?\(*(?:(?:exists|ascii|ord|substr|substring|length|char|if|sleep|benchmark) ?\(|(?:mid|concat|count|cast|convert)\(|(?:version|database|user)\( ?\))/i,
  /['"`\d]\)* ?(?:or|and|\|\||&&) ?\(+ ?select /i,
  // Quote breakout with empty strings: ' OR ''-'
  /['"`]\)* ?(?:or|and) ?(['"])\1(?: |[-&^*])/i,
  // The rest of a condition, for a parameter that isn't quoted: OR x=x
  /^(?:or|and|\|\||&&) ?\(*['"]?(\w+)['"]?\)* ?(?:=|<|>) ?\(*['"]?(?:\1\b|\d+ ?(?:--|#))/i,
  /^(?:or|and|\|\||&&) ?\(*['"]?\d+['"]?\)* ?(?:=|<|>) ?\(*['"]?\w/i,
  /^or \(*(?:\d+|true)\)* ?(?:--|#)/i,
  // Tautologies without a breakout: 1 OR 1=1, 1 AND 1=2, 1 OR 'a'='a'
  /\bor \(*\d+\)* ?(?:(?:=|<|>|like) ?\(*\d|is (?:not )?null\b)/i,
  /\band \(*(?:1 ?= ?\d|(\d+) ?= ?\1\b)/i,
  /\b(?:or|and) ?(['"])([^'"]{0,20})\1 ?= ?\1\2/i,
  /\bhaving \d+ ?= ?\d/i,
  // UNION SELECT, either after a value that it escapes from or before columns
  /['"`\d)] ?union (?:all |distinct )?\(* ?select\b/i,
  /\bunion (?:all |distinct )?\(* ?select (?:null\b|\d|\*|@@|['"]|[\w.]+ ?[,(])/i,
  // No word boundary, because some tools send UNION ALL SELECTCHAR(88)
  /\bunion all \(* ?select(?!ed|ion|ing|or)/i,
  /^union (?:distinct )?select\b/i,
  // Column count probes: 1' ORDER BY 5--
  /['"`\d]\)* (?:order|group) by \d+(?: ?, ?\d+)* ?(?:,? ?--|#|$)/i,
  /^(?:order|group) by \d+(?: ?, ?\d+)* ?(?:--|#)/i,
  // Stacked statements: 1; DROP TABLE users
  /; ?(?:drop|truncate|alter|create) (?:table|database|schema)\b/i,
  /; ?(?:insert into [\w."`]+ ?(?:\(|values|select)|delete from [\w."`]+ ?(?:where|;|--|$))/i,
  /; ?update [\w."`]+ set [\w."`]+ ?=/i,
  /; ?(?:select (?:\*|\w+ ?\()|exec(?:ute)? (?:xp_|sp_|immediate)|shutdown ?(?:;|--|$))/i,
  /\bdrop (?:table|database) [\w."`]+ ?(?:;|--)/i,
  // Functions and tables that only matter to an attacker
  /(?:\b(?:or|and|select)|[,'"`|&=(+*]) ?\(*sleep ?\( ?\d/i,
  /(?:^|\bby )\(*sleep\(\d+\)/i,
  /\bwaitfor delay ['"]|\bpg_sleep ?\( ?\d|\bbenchmark ?\( ?\d+ ?,/i,
  /\brandomblob ?\(|\bconvert ?\( ?int ?,/i,
  /\b(?:extractvalue|updatexml|load_file|xp_cmdshell) ?\(|\bexec(?:ute)? (?:master\.\.)?xp_cmdshell\b/i,
  /\binto (?:outfile|dumpfile) ['"]/i,
  /\bfrom (?:information_schema\.|sqlite_master\b|pg_catalog\.|sysobjects\b)/i,
];

/**
 * A quote and a comment that cuts off the rest of the query: admin'-- x, 1' #.
 * "#" and "/*" only count at the end, because text often has them elsewhere.
 */
const COMMENT_AFTER_QUOTE = /(['"`])\)* ?;? ?(?:--|(?:#|\/\*)[ +-]*$)/g;
/** A quote that opens a string for the query to close: ' OR '1 */
const OPEN_STRING = /(['"`])\)* ?(?:or|and) ?\(*\1\w*$/gi;
const NUMERIC_COMMENT = /^\d+\)* ?;? ?--[ +-]*$/;

/** A whole value that names a sensitive file: /etc/passwd, file:///etc/shadow */
const SENSITIVE_FILE =
  /^(?:file:\/\/|php:\/\/|[a-z]:)?[/\\]*(?:etc[/\\]+(?:passwd|shadow|group|hosts|sudoers)|proc[/\\]+self[/\\]+\w+|windows[/\\]+(?:win\.ini|system32\S*))$|^php:\/\/(?:filter|input)\b/i;
const TRAVERSAL = /\.\.;?[/\\]/;
/** In a body, a single ../ is common in text, such as a relative link. */
const DEEP_TRAVERSAL =
  /(?:\.\.;?[/\\]+){2}|\.\.;?[/\\]+(?:etc|proc|windows|\.env)\b/i;

/** Skips values without a character or word that any signature needs. */
const WORTH_CHECKING = /['"`;=<>()#|/\\\0]|--|union|select|from|null|sleep|randomblob/i;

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
  // Neither is a lone operator between quotes: '-'
  if (source !== 'body' && /^(?:\d+'\s*|(['"])[ \-&^*=]\1)$/.test(raw)) {
    return true;
  }

  const sql = raw
    .replace(/\/\*(?!!)[^*]{0,200}\*\//g, ' ')
    // MySQL runs the content of /*!50000 ... */ comments.
    .replace(/\/\*!\d*|\*\//g, ' ');
  // A comment can also hide the part that another database would run.
  return isSqlInjection(sql) || (raw.includes('/*') && isSqlInjection(raw));
}

function isSqlInjection(raw: string): boolean {
  const sql = raw.replace(/[\s\0]+/g, ' ').trim();
  return (
    NUMERIC_COMMENT.test(sql) ||
    SQL_SIGNATURES.some((signature) => signature.test(sql)) ||
    hasUnpairedQuoteBefore(COMMENT_AFTER_QUOTE, sql) ||
    hasUnpairedQuoteBefore(OPEN_STRING, sql)
  );
}

/**
 * The quote that starts the match has to be unpaired, unlike in: the 'best' --
 * really. Apostrophes inside words, as in O'Brien, don't count. Goes through the
 * text once, so many matches can't make it slow.
 */
function hasUnpairedQuoteBefore(pattern: RegExp, sql: string): boolean {
  const text = sql.replace(/(\w)'(?=\w)/g, '$1_');
  const counts: Record<string, number> = { "'": 0, '"': 0, '`': 0 };
  let position = 0;
  for (const match of text.matchAll(pattern)) {
    for (; position <= match.index; position++) {
      if (text[position] in counts) {
        counts[text[position]]++;
      }
    }
    if (counts[match[1]] % 2 === 1) {
      return true;
    }
  }
  return false;
}
