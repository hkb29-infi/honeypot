/**
 * SQL injection payloads that the rules were not written against: sqlmap's own
 * templates, filled in. sqlmap is GPL, so they are downloaded, not committed.
 */
import { createHash } from 'node:crypto';
import { inflateRawSync } from 'node:zlib';

const VERSION = '1.10.12';
const SHA256 = 'ed4d729181cfcf7dd3ebc4d3a18d7845aef346e7eeca1159e54e04d0812f58e8';

export async function heldOutPayloads(random) {
  const release = await (await fetch(`https://pypi.org/pypi/sqlmap/${VERSION}/json`)).json();
  const { url } = release.urls.find((file) => file.digests.sha256 === SHA256);
  const wheel = Buffer.from(await (await fetch(url)).arrayBuffer());
  if (createHash('sha256').update(wheel).digest('hex') !== SHA256) {
    throw new Error('The sqlmap download does not match its checksum');
  }
  const payloads = new Set();
  for (const xml of unzip(wheel, /\/xml\/payloads\/\w+\.xml$/)) {
    for (const [test] of xml.matchAll(/<test>[\s\S]*?<\/test>/g)) {
      for (const payload of render(test, random)) {
        payloads.add(payload);
      }
    }
  }
  return { name: `sqlmap ${VERSION}`, payloads: [...payloads] };
}

function render(test, random) {
  const request = tag(test, 'request');
  const template = unescapeXml(tag(request, 'payload'));
  const comment = unescapeXml(tag(request, 'comment'));
  if (!template) {
    return [];
  }
  // sqlmap can replace a value instead of adding to it, e.g. id=(SELECT ...).
  const contexts = tag(test, 'where').split(',').every((where) => where === '3')
    ? [['', '']]
    : [
        ['1', ''],
        ["1'", " AND 'a'='a"],
        ['1)', ' AND (1=1'],
        ["1')", " AND ('a'='a"],
      ];
  return contexts
    .map(([before, after]) => {
      const space = before && !template.startsWith(';') ? ' ' : '';
      return fill(before + space + template + (comment || after), random);
    })
    .filter((payload) => !/\[[A-Z_]+\d*\]/.test(payload));
}

function fill(text, random) {
  const values = new Map([
    ['[SLEEPTIME]', '5'],
    ['[DELIMITER_START]', 'qzxkq'],
    ['[DELIMITER_STOP]', 'qvbpq'],
    ['[ORIGVALUE]', '1'],
    ['[INFERENCE]', '1234=1234'],
    ['[GENERIC_SQL_COMMENT]', '-- wXyz'],
    ['[QUERY]', 'SELECT 1'],
    ['[DELAYED]', 'SLEEP(5)'],
  ]);
  return text.replace(/\[[A-Z_]+\d*\]/g, (name) => {
    if (!values.has(name) && name.startsWith('[RANDNUM')) {
      values.set(name, String(1_000 + Math.floor(random() * 9_000)));
    } else if (!values.has(name) && name.startsWith('[RANDSTR')) {
      const letter = () => String.fromCharCode(97 + Math.floor(random() * 26));
      values.set(name, letter() + letter() + letter() + letter());
    }
    return values.get(name) ?? name;
  });
}

const tag = (xml, name) => new RegExp(`<${name}>([\\s\\S]*?)</${name}>`).exec(xml)?.[1] ?? '';

const unescapeXml = (text) =>
  text
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&apos;', "'")
    .replaceAll('&amp;', '&');

/** Reads the matching files through the zip's central directory. */
function unzip(zip, pattern) {
  const files = [];
  const end = zip.lastIndexOf(Buffer.from('PK\x05\x06', 'latin1'));
  let at = zip.readUInt32LE(end + 16);
  for (let count = zip.readUInt16LE(end + 10); count > 0; count -= 1) {
    const method = zip.readUInt16LE(at + 10);
    const size = zip.readUInt32LE(at + 20);
    const nameLength = zip.readUInt16LE(at + 28);
    const local = zip.readUInt32LE(at + 42);
    if (pattern.test(zip.toString('utf8', at + 46, at + 46 + nameLength))) {
      const start = local + 30 + zip.readUInt16LE(local + 26) + zip.readUInt16LE(local + 28);
      const data = zip.subarray(start, start + size);
      files.push((method === 0 ? data : inflateRawSync(data)).toString('utf8'));
    }
    at += 46 + nameLength + zip.readUInt16LE(at + 30) + zip.readUInt16LE(at + 32);
  }
  return files;
}
