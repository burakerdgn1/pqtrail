import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { scan, type CryptoComponent } from '../src/scan.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'corpus', 'jsts');
const SNIPPET = /^pqtrail:snippet=(sha256:[0-9a-f]{64})$/;

interface SnippetHit {
  location: string;
  line: number;
  snippet: string;
}

function snippets(dir: string): SnippetHit[] {
  const out: SnippetHit[] = [];
  for (const c of scan(path.join(ROOT, dir)).bom.components) {
    if (c.type !== 'cryptographic-asset') continue;
    for (const o of (c as CryptoComponent).evidence.occurrences) {
      const tok = o.additionalContext.split(' ').find((t) => t.startsWith('pqtrail:snippet='));
      const m = tok?.match(SNIPPET);
      out.push({ location: o.location, line: o.line, snippet: m?.[1] ?? '' });
    }
  }
  return out;
}

describe('snippet hashes on the corpus samples', () => {
  it.each(['114-snippet-call', '115-snippet-whitespace', '116-snippet-repeat', '117-snippet-different'])('%s', (dir) => {
    const expected = JSON.parse(fs.readFileSync(path.join(ROOT, dir, 'expected.snippets.json'), 'utf8')) as SnippetHit[];
    expect(snippets(dir)).toEqual(expected);
  });

  it('keeps the hash across a line shift, an internal comment and extra spaces', () => {
    expect(snippets('114-snippet-call').map((s) => s.snippet)).toEqual(snippets('115-snippet-whitespace').map((s) => s.snippet));
  });

  it('hashes a different call differently', () => {
    const call = snippets('114-snippet-call')[0]?.snippet;
    const other = snippets('117-snippet-different')[0]?.snippet;
    expect(call).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(other).not.toBe(call);
  });

  it('keeps two equal hashes when the same call is repeated', () => {
    const hits = snippets('116-snippet-repeat');
    expect(hits).toHaveLength(2);
    expect(hits[0]?.snippet).toMatch(/^sha256:[0-9a-f]{64}$/);
    expect(hits[1]?.snippet).toBe(hits[0]?.snippet);
  });
});
