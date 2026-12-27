const INJECTION_SIGNATURES = [
  // Quote breakout: ' OR 1=1, ' AND 'a'='a, '; DROP TABLE, ' --
  /'\s*(?:or|and)\b[^=]{0,40}=/i,
  /'\s*(?:;|--|\|\|)/,
  // A number followed by a stray quote, the usual first probe: ?id=1'
  /^\d+'\s*$/,
  // Numeric tautology: 1 OR 1=1
  /\bor\s+\d+\s*=\s*\d+/i,
  // UNION SELECT, including UNION/**/SELECT and UNION ALL SELECT
  /\bunion[\s/*]+(?:all[\s/*]+)?select\b/i,
  // Trailing SQL comment: admin--
  /--\s*$/,
  // Directory traversal
  /\.\.[/\\]/,
];

/**
 * Checks decoded query names and values. URL.search stays percent-encoded, so
 * matching against it misses quotes and spaces.
 */
export function hasInjectionSignature(params: URLSearchParams): boolean {
  let found = false;
  params.forEach((value, name) => {
    found ||= INJECTION_SIGNATURES.some(
      (signature) => signature.test(name) || signature.test(value),
    );
  });
  return found;
}
