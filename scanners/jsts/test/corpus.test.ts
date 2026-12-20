import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { categoryOf, measureCorpus } from '../src/measure.js';
import { scan } from '../src/scan.js';

const CORPUS = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'corpus', 'jsts');

describe('corpus measurement (S2)', () => {
  it('meets recall >= 0.90 and precision >= 0.95', () => {
    const report = measureCorpus(CORPUS);
    const mismatches = report.examples
      .filter((e) => e.fp > 0 || e.fn > 0)
      .map((e) => `${e.example}: FP ${e.falsePositives.join(', ')} FN ${e.falseNegatives.join(', ')}`);
    expect(report.examples.length).toBeGreaterThan(0);
    expect(report.total.recall, mismatches.join('\n')).toBeGreaterThanOrEqual(0.9);
    expect(report.total.precision, mismatches.join('\n')).toBeGreaterThanOrEqual(0.95);
  });

  it('assigns categories by folder name', () => {
    expect(categoryOf('001-require-crypto-md5')).toBe('node:crypto');
    expect(categoryOf('024-webcrypto-global-digest')).toBe('webcrypto');
    expect(categoryOf('041-noble-curves')).toBe('libraries');
    expect(categoryOf('054-hard-dynamic-webcrypto')).toBe('hard-cases');
    expect(categoryOf('058-fp-shadowed-crypto')).toBe('fp-traps');
    expect(categoryOf('063-mixed-real-and-fake')).toBe('fp-traps');
  });
});

interface Asset {
  type: string;
  name: string;
  cryptoProperties?: unknown;
  evidence?: { occurrences: unknown[] };
  properties?: unknown;
}

/** Snippet tokens are scanner output; the frozen corpus examples do not carry them. */
const SNIPPET_TOKEN = /^pqtrail:snippet=sha256:[0-9a-f]{64}$/;

function withoutSnippets(occurrences: unknown[] | undefined): unknown[] | undefined {
  if (!occurrences) return occurrences;
  return occurrences.map((o) => {
    if (o === null || typeof o !== 'object' || !('additionalContext' in o)) return o;
    const rec = { ...(o as Record<string, unknown>) };
    if (typeof rec.additionalContext !== 'string') return o;
    rec.additionalContext = rec.additionalContext.split(' ').filter((t) => !SNIPPET_TOKEN.test(t)).join(' ');
    return rec;
  });
}

/** Crypto components without their bom-ref (a placeholder in the corpus), in a stable order. */
function assets(components: unknown[]): unknown[] {
  return (components as Asset[])
    .filter((c) => c.type === 'cryptographic-asset')
    .map((c) => ({
      name: c.name,
      crypto: c.cryptoProperties,
      occurrences: withoutSnippets(c.evidence?.occurrences),
      properties: c.properties,
    }))
    .sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
}

// The measured tuple leaves out curve, padding, offset, API and test context; policies
// and reports read them, so they are compared exactly here.
describe('corpus components match in full', () => {
  const examples = fs.readdirSync(CORPUS).filter((d) => /^\d{3}-/.test(d)).sort();
  it.each(examples)('%s', (d) => {
    const expected = JSON.parse(fs.readFileSync(path.join(CORPUS, d, 'expected.cbom.json'), 'utf8')) as { components: unknown[] };
    expect(assets(scan(path.join(CORPUS, d)).bom.components)).toEqual(assets(expected.components));
  });
});
