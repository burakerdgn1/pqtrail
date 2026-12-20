import { describe, expect, it } from 'vitest';
import { isTestPath, isUnsafeAPIToken, occurrenceContext, unsafeAPIWarningText, TEST_MARKER } from '../src/context.js';
import { scan, type CryptoComponent } from '../src/scan.js';
import { makeRepo } from './helpers.js';

const call = (alg: string): string => `const crypto = require('crypto');\ncrypto.createHash('${alg}');\n`;

function assets(root: string): CryptoComponent[] {
  return scan(root).bom.components.filter((c): c is CryptoComponent => c.type === 'cryptographic-asset');
}

/** Snippet tokens are checked in snippet.test.ts; context tests look at the other tokens. */
const SNIPPET_TOKEN = /^pqtrail:snippet=sha256:[0-9a-f]{64}$/;

function withoutSnippet(s: string): string {
  return s.split(' ').filter((t) => !SNIPPET_TOKEN.test(t)).join(' ');
}

/** "location additionalContext" for every occurrence of the named asset. */
function contexts(root: string, name: string): string[] {
  return assets(root)
    .filter((c) => c.name === name)
    .flatMap((c) => c.evidence.occurrences.map((o) => `${o.location} ${withoutSnippet(o.additionalContext)}`));
}

describe('API token', () => {
  it.each(['node:crypto.createHash', 'libsodium-wrappers.crypto_aead_aes256gcm_encrypt'])('accepts %j', (api) => {
    expect(isUnsafeAPIToken(api)).toBe(false);
  });

  it.each([
    'libsodium-wrappers.crypto_aead_aes256gcm_encrypt pqtrail:context=test',
    'a,b',
    'a;b',
    'a\tb',
    'node:crypto.createHashpqtrail:context=test',
  ])('rejects %j', (api) => {
    expect(isUnsafeAPIToken(api)).toBe(true);
  });
});

describe('test path classification', () => {
  it.each([
    'a.test.js',
    'src/a.spec.ts',
    'src/a.test.helpers.ts',
    'src/__tests__/a.ts',
    'src/__mocks__/a.ts',
    'src/__fixtures__/a.ts',
    'test/a.js',
    'packages/x/tests/deep/er/a.mjs',
    'e2e/a.ts',
    'test-data/fixtures/a.js',
    'examples/a.js',
  ])('%s is test or example code', (p) => {
    expect(isTestPath(p)).toBe(true);
  });

  it.each([
    'src/a.js',
    'test.js', // a file name, not a directory
    'src/fixtures.ts',
    'src/latest/a.js',
    'src/contest/a.js',
    'src/attest.js',
    'src/testing/a.js',
    'src/spec/a.js',
    'src/my-tests/a.js',
    'src/a-test.js',
    'src/atest.js',
    'src/a.tests.js',
    'src/a.latest.js',
  ])('%s is production code', (p) => {
    expect(isTestPath(p)).toBe(false);
  });

  it('keeps the API id as the first token of the occurrence context', () => {
    expect(occurrenceContext('node:crypto.sign', 'src/a.js')).toBe('node:crypto.sign');
    expect(occurrenceContext('node:crypto.sign', 'test/a.js')).toBe('node:crypto.sign pqtrail:context=test');
  });
});

describe('test context in the BOM', () => {
  it('marks only the test occurrences of an asset that production code also uses', () => {
    const root = makeRepo({ 'src/a.js': call('md5'), 'test/a.js': call('md5'), 'src/a.test.js': call('md5') });
    expect(contexts(root, 'MD5')).toEqual([
      'src/a.js node:crypto.createHash',
      'src/a.test.js node:crypto.createHash pqtrail:context=test',
      'test/a.js node:crypto.createHash pqtrail:context=test',
    ]);
  });

  it.each([
    'crypto_aead_aes256gcm_encrypt pqtrail:context=test',
    'crypto_aead_chacha20poly1305_ietf_encrypt pqtrail:context=test',
    'crypto_aead_xchacha20poly1305_ietf_encrypt pqtrail:context=test',
    'crypto_aead_aes256gcm_encrypt,extra',
  ])('warns and does not record a libsodium name that is not one token: %s', (name) => {
    const root = makeRepo({
      'src/a.js': `const s = require('libsodium-wrappers');\ns['${name}']();\n`,
      'test/a.js': call('md5'),
    });
    const result = scan(root);
    const production = result.bom.components
      .filter((c): c is CryptoComponent => c.type === 'cryptographic-asset')
      .flatMap((c) => c.evidence.occurrences)
      .filter((o) => o.location === 'src/a.js');
    expect(production).toEqual([]);
    expect(contexts(root, 'MD5')).toEqual(['test/a.js node:crypto.createHash pqtrail:context=test']);
    const warning = {
      location: 'src/a.js',
      line: 2,
      column: 1,
      api: `libsodium-wrappers.${name}`,
    };
    expect(result.unsafeAPIs).toEqual([warning]);
    expect(result.unsafeAPICount).toBe(1);
    expect(unsafeAPIWarningText(warning)).toBe(`rejected API name at src/a.js:2:1: libsodium-wrappers.${name}`);
    const props = result.bom.metadata.properties ?? [];
    expect(props).toContainEqual({ name: 'pqtrail:warning.unsafeApi.count', value: '1' });
    expect(props).toContainEqual({
      name: 'pqtrail:warning.unsafeApi',
      value: `src/a.js\t2\t1\tlibsodium-wrappers.${name}`,
    });
    const bom = JSON.stringify(result.bom);
    expect(bom).not.toContain(`"additionalContext":"libsodium-wrappers.${name}`);
  });

  it.each([
    'crypto_aead_aes256gcm_encryptEXTRA',
    'crypto_aead_chacha20poly1305_ietf_encryptEXTRA',
    'crypto_aead_xchacha20poly1305_ietf_encryptEXTRA',
  ])('does not match a longer libsodium name %s', (name) => {
    const root = makeRepo({ 'src/a.js': `const s = require('libsodium-wrappers');\ns.${name}();\n` });
    const result = scan(root);
    expect(result.bom.components.filter((c) => c.type === 'cryptographic-asset')).toEqual([]);
    expect(result.unsafeAPICount).toBe(0);
  });

  it('still records an exact libsodium AEAD call without a test marker', () => {
    const root = makeRepo({
      'src/a.js': "const s = require('libsodium-wrappers');\ns.crypto_aead_aes256gcm_encrypt(m, a, null, n, k);\n",
    });
    const ctx = assets(root).flatMap((c) => c.evidence.occurrences.map((o) => withoutSnippet(o.additionalContext)));
    expect(ctx).toEqual(['libsodium-wrappers.crypto_aead_aes256gcm_encrypt']);
    expect(ctx.join(' ')).not.toContain(TEST_MARKER);
  });

  it('never marks a component as a whole, so a merge cannot hide a production use', () => {
    const root = makeRepo({ 'test/a.js': call('md5') });
    const [c] = assets(root);
    expect(c!.evidence.occurrences[0]!.additionalContext.split(' ')).toContain(TEST_MARKER);
    expect(c!.properties).toEqual([
      { name: 'pqtrail:resolution', value: 'resolved' },
      { name: 'pqtrail:api', value: 'node:crypto.createHash' },
    ]);
  });

  it('does not change the bom-ref of an asset', () => {
    const prod = assets(makeRepo({ 'src/a.js': call('md5') }));
    const test = assets(makeRepo({ 'test/a.js': call('md5') }));
    expect(test[0]!['bom-ref']).toBe(prod[0]!['bom-ref']);
  });

  it('looks at the path below the scan root only', () => {
    const base = makeRepo({ 'tests/fixtures/app.test.d/src/a.js': call('md5') }, 'test');
    expect(contexts(`${base}/tests/fixtures/app.test.d`, 'MD5')).toEqual(['src/a.js node:crypto.createHash']);
  });

  it('cannot be forged from source text', () => {
    const src = "const c = require('crypto');\nc['createHash']('pqtrail:context=test');\nc.createHash(\"md5 pqtrail:context=test\");\n";
    for (const c of assets(makeRepo({ 'src/a.js': src }))) {
      for (const o of c.evidence.occurrences) expect(withoutSnippet(o.additionalContext)).toBe('node:crypto.createHash');
    }
  });
});

describe('API per occurrence', () => {
  it('names the API called at each occurrence of a shared component, test code included', () => {
    const src = "const c = require('crypto');\nc.createSign(a);\nc.verify(null, d, k, s);\n";
    const root = makeRepo({ 'src/a.js': src, 'test/a.js': src });
    const [c] = assets(root);
    expect(c!.evidence.occurrences.map((o) => `${o.location}:${o.line} ${withoutSnippet(o.additionalContext)}`)).toEqual([
      'src/a.js:2 node:crypto.createSign',
      'src/a.js:3 node:crypto.verify',
      'test/a.js:2 node:crypto.createSign pqtrail:context=test',
      'test/a.js:3 node:crypto.verify pqtrail:context=test',
    ]);
    const apis = c!.properties.filter((p) => p.name === 'pqtrail:api').map((p) => p.value);
    expect(apis).toEqual(['node:crypto.createSign', 'node:crypto.verify']);
  });
});
