/** The most URL-decoding applied to any value. */
const MAX_DECODE_PASSES = 3;
export const MAX_BODY_BYTES = 16 * 1_024;

/**
 * Returns the text as sent and after each further round of URL decoding, up to
 * MAX_DECODE_PASSES in total. Pass how many rounds a parser has already done.
 */
export function decodings(text: string, passesDone = 0): string[] {
  const forms = [text];
  for (let pass = passesDone; pass < MAX_DECODE_PASSES; pass++) {
    const decoded = percentDecode(forms[forms.length - 1]);
    if (decoded === forms[forms.length - 1]) {
      break;
    }
    forms.push(decoded);
  }
  return forms;
}

/** Unlike decodeURIComponent, leaves malformed escapes alone instead of throwing. */
function percentDecode(text: string): string {
  return text
    // Overlong UTF-8 for "." and "/", which some servers accept.
    .replace(/%c0%ae/gi, '.')
    .replace(/%c0%af/gi, '/')
    .replace(/(?:%[0-9a-f]{2})+/gi, (escapes) =>
      new TextDecoder().decode(
        Uint8Array.from(escapes.slice(1).split('%'), (hex) => Number.parseInt(hex, 16)),
      ),
    );
}

/** Returns every name and value. */
export function paramStrings(params: URLSearchParams): string[] {
  const strings: string[] = [];
  params.forEach((value, name) => strings.push(name, value));
  return strings;
}

/**
 * Reads at most maxBytes of the body and leaves the request itself unread, so
 * it can still be forwarded. The limit holds without a Content-Length.
 */
export async function readBodyPrefix(
  request: Request,
  maxBytes = MAX_BODY_BYTES,
): Promise<{ text: string; truncated: boolean }> {
  const body = request.clone().body;
  if (!body) {
    return { text: '', truncated: false };
  }
  const reader = body.getReader();
  const prefix = new Uint8Array(maxBytes);
  let length = 0;
  let truncated = false;
  while (!truncated) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    const kept = value.subarray(0, maxBytes - length);
    prefix.set(kept, length);
    length += kept.length;
    truncated = kept.length < value.length;
  }
  if (truncated) {
    // Not awaited: with a cloned body this settles only when both copies end.
    reader.cancel().catch(() => {});
  }
  return { text: new TextDecoder().decode(prefix.subarray(0, length)), truncated };
}

/**
 * Returns the keys and values in a JSON or form body, or an empty list for any
 * other type. JSON that is cut off or malformed is returned as one raw string.
 */
export async function readBodyStrings(request: Request): Promise<string[]> {
  const type = request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() ?? '';
  const isForm = type === 'application/x-www-form-urlencoded';
  if (!request.body || !(isForm || /[/+]json$/.test(type))) {
    return [];
  }
  const { text } = await readBodyPrefix(request);
  if (isForm) {
    return paramStrings(new URLSearchParams(text));
  }
  try {
    return jsonStrings(JSON.parse(text));
  } catch {
    // Cut off or malformed, so JSON.parse hasn't undone escapes such as \u0027.
    return [
      text.replace(/\\(?:u([0-9a-f]{4})|(.))/gi, (_, hex?: string, char = ' ') =>
        hex ? String.fromCharCode(Number.parseInt(hex, 16)) : /[nrtbf]/.test(char) ? ' ' : char,
      ),
    ];
  }
}

/** Uses a list instead of recursion, so deep nesting can't overflow the stack. */
function jsonStrings(root: unknown): string[] {
  const strings: string[] = [];
  const pending = [root];
  while (pending.length > 0) {
    const value = pending.pop();
    if (typeof value === 'string') {
      strings.push(value);
    } else if (typeof value === 'object' && value !== null) {
      for (const [key, child] of Object.entries(value)) {
        if (!Array.isArray(value)) {
          strings.push(key);
        }
        pending.push(child);
      }
    }
  }
  return strings;
}
