#!/usr/bin/env node
// Sanity checker for corpus/jsts/*/expected.cbom.json (Node 22 builtins only).
//
// Checks per example folder:
//   - README.md, at least one source file and expected.cbom.json exist
//   - expected.cbom.json parses, is CycloneDX 1.7, uses only known field names
//     and enum values taken from internal/cbom/schema (read-only)
//   - every crypto component matches the canonical name -> algorithmProperties
//     table in CONVENTIONS.md (mirrored below as CANON)
//   - every occurrence points at an existing file/line, the text at
//     (line, offset) is code (not comment/string) and starts with the callee
//     expression recorded in `symbol`, followed by a call
// Usage: node corpus/jsts/tools/check-expected.mjs

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const CORPUS = path.resolve(here, '..');
const SCHEMA_DIR = path.resolve(CORPUS, '..', '..', 'internal', 'cbom', 'schema');
const SOURCE_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.cts']);

// ---- enums from the official schema --------------------------------------
const bomSchema = JSON.parse(fs.readFileSync(path.join(SCHEMA_DIR, 'bom-1.7.schema.json'), 'utf8'));
const defsSchema = JSON.parse(fs.readFileSync(path.join(SCHEMA_DIR, 'cryptography-defs.schema.json'), 'utf8'));
const D = bomSchema.definitions;
const AP = D.cryptoProperties.properties.algorithmProperties.properties;
const ENUM = {
  componentType: new Set(D.component.properties.type.enum),
  assetType: new Set(D.cryptoProperties.properties.assetType.enum),
  primitive: new Set(AP.primitive.enum),
  mode: new Set(AP.mode.enum),
  padding: new Set(AP.padding.enum),
  algorithmFamily: new Set(defsSchema.definitions.algorithmFamiliesEnum.enum),
  ellipticCurve: new Set(defsSchema.definitions.ellipticCurvesEnum.enum),
};
const KEYS = {
  top: new Set(Object.keys(bomSchema.properties)),
  metadata: new Set(Object.keys(D.metadata.properties)),
  component: new Set(Object.keys(D.component.properties)),
  cryptoProperties: new Set(Object.keys(D.cryptoProperties.properties)),
  algorithmProperties: new Set(Object.keys(AP)),
  evidence: new Set(Object.keys(D.componentEvidence.properties)),
  occurrence: new Set(Object.keys(D.componentEvidence.properties.occurrences.items.properties)),
  dependency: new Set(Object.keys(D.dependency.properties)),
};

// ---- canonical mapping (must match CONVENTIONS.md) -------------------------
const Q0 = { nistQuantumSecurityLevel: 0 };
const CANON = {
  'MD5': [{ primitive: 'hash', algorithmFamily: 'MD5' }],
  'SHA-1': [{ primitive: 'hash', algorithmFamily: 'SHA-1' }],
  'SHA-256': [{ primitive: 'hash', algorithmFamily: 'SHA-2', parameterSetIdentifier: '256' }],
  'SHA-384': [{ primitive: 'hash', algorithmFamily: 'SHA-2', parameterSetIdentifier: '384' }],
  'SHA-512': [{ primitive: 'hash', algorithmFamily: 'SHA-2', parameterSetIdentifier: '512' }],
  'SHA3-256': [{ primitive: 'hash', algorithmFamily: 'SHA-3', parameterSetIdentifier: '256' }],
  'HMAC': [{ primitive: 'mac', algorithmFamily: 'HMAC' }],
  'HMAC-SHA-1': [{ primitive: 'mac', algorithmFamily: 'HMAC' }],
  'HMAC-SHA-256': [{ primitive: 'mac', algorithmFamily: 'HMAC' }],
  'AES-128-GCM': [{ primitive: 'ae', algorithmFamily: 'AES', parameterSetIdentifier: '128', mode: 'gcm' }],
  'AES-256-GCM': [{ primitive: 'ae', algorithmFamily: 'AES', parameterSetIdentifier: '256', mode: 'gcm' }],
  'AES-256-CBC': [{ primitive: 'block-cipher', algorithmFamily: 'AES', parameterSetIdentifier: '256', mode: 'cbc' }],
  'AES-128-ECB': [{ primitive: 'block-cipher', algorithmFamily: 'AES', parameterSetIdentifier: '128', mode: 'ecb' }],
  'AES-GCM': [{ primitive: 'ae', algorithmFamily: 'AES', mode: 'gcm' }],
  'AES-CBC': [{ primitive: 'block-cipher', algorithmFamily: 'AES', mode: 'cbc' }],
  'DES-EDE3-CBC': [{ primitive: 'block-cipher', algorithmFamily: '3DES', mode: 'cbc' }],
  'DES-EDE3-ECB': [{ primitive: 'block-cipher', algorithmFamily: '3DES', mode: 'ecb' }],
  'RC4': [{ primitive: 'stream-cipher', algorithmFamily: 'RC4' }],
  'ChaCha20-Poly1305': [{ primitive: 'ae', algorithmFamily: 'ChaCha20' }],
  'RSA-2048': [
    { primitive: 'pke', parameterSetIdentifier: '2048', ...Q0 },
    { primitive: 'pke', algorithmFamily: 'RSAES-OAEP', parameterSetIdentifier: '2048', padding: 'oaep', ...Q0 },
  ],
  'RSA-4096': [{ primitive: 'pke', parameterSetIdentifier: '4096', ...Q0 }],
  'RSA-OAEP': [{ primitive: 'pke', algorithmFamily: 'RSAES-OAEP', padding: 'oaep', ...Q0 }],
  'RSASSA-PKCS1': [{ primitive: 'signature', algorithmFamily: 'RSASSA-PKCS1', padding: 'pkcs1v15', ...Q0 }],
  'RSASSA-PKCS1-SHA-1': [{ primitive: 'signature', algorithmFamily: 'RSASSA-PKCS1', padding: 'pkcs1v15', ...Q0 }],
  'RSASSA-PKCS1-SHA-256': [{ primitive: 'signature', algorithmFamily: 'RSASSA-PKCS1', padding: 'pkcs1v15', ...Q0 }],
  'RSA-PSS-SHA-256': [{ primitive: 'signature', algorithmFamily: 'RSASSA-PSS', ...Q0 }],
  'ECDSA': [{ primitive: 'signature', algorithmFamily: 'ECDSA', ...Q0 }],
  'ECDSA-P-256': [{ primitive: 'signature', algorithmFamily: 'ECDSA', ellipticCurve: 'nist/P-256', ...Q0 }],
  'ECDSA-P-384': [{ primitive: 'signature', algorithmFamily: 'ECDSA', ellipticCurve: 'nist/P-384', ...Q0 }],
  'ECDSA-secp256k1': [{ primitive: 'signature', algorithmFamily: 'ECDSA', ellipticCurve: 'secg/secp256k1', ...Q0 }],
  'ECDH': [{ primitive: 'key-agree', algorithmFamily: 'ECDH', ...Q0 }],
  'ECDH-P-256': [{ primitive: 'key-agree', algorithmFamily: 'ECDH', ellipticCurve: 'nist/P-256', ...Q0 }],
  'ECDH-P-384': [{ primitive: 'key-agree', algorithmFamily: 'ECDH', ellipticCurve: 'nist/P-384', ...Q0 }],
  'Ed25519': [{ primitive: 'signature', algorithmFamily: 'EdDSA', ellipticCurve: 'other/Ed25519', ...Q0 }],
  'X25519': [{ primitive: 'key-agree', algorithmFamily: 'ECDH', ellipticCurve: 'other/Curve25519', ...Q0 }],
  'DH-2048': [{ primitive: 'key-agree', algorithmFamily: 'FFDH', parameterSetIdentifier: '2048', ...Q0 }],
  'PBKDF2-HMAC-SHA-256': [{ primitive: 'kdf', algorithmFamily: 'PBKDF2' }],
  'PBKDF2-HMAC-SHA-512': [{ primitive: 'kdf', algorithmFamily: 'PBKDF2' }],
  'HKDF-SHA-256': [{ primitive: 'kdf', algorithmFamily: 'HKDF' }],
  'HKDF-SHA-512': [{ primitive: 'kdf', algorithmFamily: 'HKDF' }],
  'scrypt': [{ primitive: 'kdf' }],
  'bcrypt': [{ primitive: 'kdf', algorithmFamily: 'bcrypt' }],
  'CSPRNG': [{ primitive: 'drbg' }],
  'UNRESOLVED': ['hash', 'mac', 'signature', 'kdf', 'key-agree', 'unknown'].map((p) => ({ primitive: p })),
  'AES-128-CBC': [{ primitive: 'block-cipher', algorithmFamily: 'AES', parameterSetIdentifier: '128', mode: 'cbc' }],
  'AES-256-ECB': [{ primitive: 'block-cipher', algorithmFamily: 'AES', parameterSetIdentifier: '256', mode: 'ecb' }],
  'AES-CTR': [{ primitive: 'block-cipher', algorithmFamily: 'AES', mode: 'ctr' }],
  'XSalsa20-Poly1305': [{ primitive: 'ae', algorithmFamily: 'Salsa20' }],
  'ECDH-P-521': [{ primitive: 'key-agree', algorithmFamily: 'ECDH', ellipticCurve: 'nist/P-521', ...Q0 }],
};

// ---- protocol assets (CONVENTIONS.md section 11.1) ---------------------------
const PROTOCOL_VERSIONS = new Set(['1.0', '1.1', '1.2', '1.3']);
const PROTOCOL_KEYS = new Set(Object.keys(D.cryptoProperties.properties.protocolProperties.properties));
const SUITE_KEYS = new Set(Object.keys(D.cipherSuite.properties));
function checkProtocol(where, name, cp) {
  if (cp.algorithmProperties) fail(where, 'protocol asset with algorithmProperties');
  const pp = cp.protocolProperties || {};
  checkKeys(where, pp, PROTOCOL_KEYS, 'protocolProperties');
  if (pp.type !== 'tls') fail(where, 'protocolProperties.type must be tls');
  if ('version' in pp && !PROTOCOL_VERSIONS.has(pp.version)) fail(where, `bad version ${pp.version}`);
  const suites = pp.cipherSuites || [];
  for (const s of suites) {
    checkKeys(where, s, SUITE_KEYS, 'cipherSuite');
    if (!/^TLS_[A-Z0-9_]+$/.test(s.name)) fail(where, `cipher suite must be an IANA name: ${s.name}`);
  }
  const names = suites.map((s) => s.name);
  if ([...new Set(names)].sort().join() !== names.join()) fail(where, 'cipherSuites must be sorted and unique');
  if ('version' in pp) {
    if (name !== `TLS ${pp.version}` || suites.length) fail(where, 'version asset is "TLS <version>" without cipherSuites');
  } else if (name === 'TLS') {
    if (!suites.length) fail(where, '"TLS" asset needs cipherSuites');
  } else if (name !== 'UNRESOLVED' || suites.length) {
    fail(where, `bad protocol asset name "${name}"`);
  }
}
const KEY_SIZE = { 'RSA-2048': '2048', 'RSA-4096': '4096', 'DH-2048': '2048' };

// ---- helpers ----------------------------------------------------------------
let errors = 0;
function fail(where, msg) {
  errors++;
  console.error(`FAIL ${where}: ${msg}`);
}
function sameObj(a, b) {
  const ka = Object.keys(a).sort();
  const kb = Object.keys(b).sort();
  return ka.length === kb.length && ka.every((k, i) => k === kb[i] && a[k] === b[k]);
}
function checkKeys(where, obj, allowed, label) {
  for (const k of Object.keys(obj)) if (!allowed.has(k)) fail(where, `unknown ${label} field "${k}"`);
}
function listFiles(dir, base = '') {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const rel = base ? `${base}/${e.name}` : e.name;
    if (e.isDirectory()) out.push(...listFiles(path.join(dir, e.name), rel));
    else out.push(rel);
  }
  return out;
}

// Marks every character of `src` as code (0), comment (1) or string (2).
// Good enough for the tiny corpus files (handles //, /* */, '', "", `` with ${}).
function classify(src) {
  const kind = new Uint8Array(src.length);
  const stack = []; // template nesting: brace depth per open ${
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    const n = src[i + 1];
    if (c === '/' && n === '/') {
      while (i < src.length && src[i] !== '\n') kind[i++] = 1;
    } else if (c === '/' && n === '*') {
      const end = src.indexOf('*/', i + 2);
      const stop = end < 0 ? src.length : end + 2;
      while (i < stop) kind[i++] = 1;
    } else if (c === '\'' || c === '"') {
      kind[i++] = 2;
      while (i < src.length && src[i] !== c && src[i] !== '\n') {
        if (src[i] === '\\') kind[i++] = 2;
        kind[i++] = 2;
      }
      if (i < src.length) kind[i++] = 2;
    } else if (c === '`' || (c === '}' && stack.length && stack[stack.length - 1] === 0)) {
      if (c === '}') stack.pop();
      kind[i++] = 2;
      while (i < src.length && src[i] !== '`') {
        if (src[i] === '\\') { kind[i++] = 2; kind[i++] = 2; continue; }
        if (src[i] === '$' && src[i + 1] === '{') { i += 2; stack.push(0); break; }
        kind[i++] = 2;
      }
      if (src[i] === '`') kind[i++] = 2;
    } else {
      if (stack.length) {
        if (c === '{') stack[stack.length - 1]++;
        else if (c === '}') stack[stack.length - 1]--;
      }
      i++;
    }
  }
  return kind;
}

// ---- main -------------------------------------------------------------------
const dirs = fs.readdirSync(CORPUS, { withFileTypes: true })
  .filter((e) => e.isDirectory() && /^\d{3}-[a-z0-9-]+$/.test(e.name))
  .map((e) => e.name)
  .sort();

let nOcc = 0;
let nResolved = 0;
let nUnresolved = 0;
let nEmpty = 0;
const seenNums = new Set();

for (const dir of dirs) {
  const abs = path.join(CORPUS, dir);
  const num = dir.slice(0, 3);
  if (seenNums.has(num)) fail(dir, 'duplicate example number');
  seenNums.add(num);

  const files = listFiles(abs);
  const sources = files.filter((f) => SOURCE_EXT.has(path.extname(f)));
  if (!files.includes('README.md')) fail(dir, 'missing README.md');
  else {
    const lines = fs.readFileSync(path.join(abs, 'README.md'), 'utf8').trim().split('\n');
    if (lines.length < 2 || lines.length > 5) fail(dir, `README.md has ${lines.length} lines (want 2-4 + title)`);
  }
  if (sources.length === 0) fail(dir, 'no source files');
  for (const s of sources) {
    const n = fs.readFileSync(path.join(abs, s), 'utf8').trimEnd().split('\n').length;
    if (n > 30) fail(`${dir}/${s}`, `source has ${n} lines (max 30)`);
  }
  if (!files.includes('expected.cbom.json')) { fail(dir, 'missing expected.cbom.json'); continue; }

  let bom;
  try {
    bom = JSON.parse(fs.readFileSync(path.join(abs, 'expected.cbom.json'), 'utf8'));
  } catch (e) {
    fail(dir, `expected.cbom.json does not parse: ${e.message}`);
    continue;
  }
  const W = `${dir}/expected.cbom.json`;
  checkKeys(W, bom, KEYS.top, 'top-level');
  if (bom.bomFormat !== 'CycloneDX') fail(W, 'bomFormat must be CycloneDX');
  if (bom.specVersion !== '1.7') fail(W, 'specVersion must be "1.7"');
  if (!Number.isInteger(bom.version) || bom.version < 1) fail(W, 'version must be an integer >= 1');
  if (bom.metadata) {
    checkKeys(W, bom.metadata, KEYS.metadata, 'metadata');
    const mc = bom.metadata.component;
    if (!mc || mc.type !== 'application' || mc['bom-ref'] !== 'app:root' || mc.name !== dir) {
      fail(W, 'metadata.component must be { type: application, bom-ref: app:root, name: <folder> }');
    }
  }
  if (!Array.isArray(bom.components)) { fail(W, 'components must be an array'); continue; }

  const refs = new Set(['app:root']);
  const fileComps = new Set();
  const identities = new Set();
  const usedLocations = new Set();
  const cryptoComps = bom.components.filter((c) => c.type === 'cryptographic-asset');
  if (cryptoComps.length === 0) nEmpty++;

  for (const c of bom.components) {
    const where = `${W} component ${c.name}`;
    checkKeys(where, c, KEYS.component, 'component');
    if (!ENUM.componentType.has(c.type)) fail(where, `bad type ${c.type}`);
    if (c.type !== 'file' && c.type !== 'cryptographic-asset') fail(where, 'only file and cryptographic-asset components allowed');
    if (!c['bom-ref']) fail(where, 'missing bom-ref');
    if (refs.has(c['bom-ref'])) fail(where, `duplicate bom-ref ${c['bom-ref']}`);
    refs.add(c['bom-ref']);
    if (c.type === 'file') {
      if (c['bom-ref'] !== `file:${c.name}`) fail(where, 'file bom-ref must be file:<name>');
      if (!sources.includes(c.name)) fail(where, 'file component does not name a source file of the example');
      fileComps.add(c.name);
      continue;
    }
    // cryptographic-asset
    const cp = c.cryptoProperties;
    if (!cp) { fail(where, 'missing cryptoProperties'); continue; }
    checkKeys(where, cp, KEYS.cryptoProperties, 'cryptoProperties');
    const isProtocol = cp.assetType === 'protocol';
    if ((cp.assetType !== 'algorithm' && !isProtocol) || !ENUM.assetType.has(cp.assetType)) fail(where, 'assetType must be algorithm or protocol');
    if (isProtocol) checkProtocol(where, c.name, cp);
    const ap = cp.algorithmProperties || {};
    checkKeys(where, ap, KEYS.algorithmProperties, 'algorithmProperties');
    if (!isProtocol && !ENUM.primitive.has(ap.primitive)) fail(where, `bad primitive ${ap.primitive}`);
    for (const k of ['mode', 'padding', 'algorithmFamily', 'ellipticCurve']) {
      if (k in ap && !ENUM[k].has(ap[k])) fail(where, `bad ${k} ${ap[k]}`);
    }
    if ('curve' in ap) fail(where, 'deprecated field curve; use ellipticCurve');
    if ('nistQuantumSecurityLevel' in ap) {
      const q = ap.nistQuantumSecurityLevel;
      if (!Number.isInteger(q) || q < 0 || q > 6) fail(where, 'nistQuantumSecurityLevel must be 0..6');
    }
    const variants = isProtocol ? null : CANON[c.name];
    if (!isProtocol && !variants) fail(where, `name "${c.name}" is not in the canonical table`);
    else if (variants && !variants.some((v) => sameObj(v, ap))) fail(where, `algorithmProperties ${JSON.stringify(ap)} do not match canonical ${JSON.stringify(variants)}`);

    const props = c.properties || [];
    const res = props.filter((p) => p.name === 'pqtrail:resolution').map((p) => p.value);
    const apis = props.filter((p) => p.name === 'pqtrail:api').map((p) => p.value);
    if (res.length !== 1 || !['resolved', 'unresolved'].includes(res[0])) fail(where, 'need exactly one pqtrail:resolution (resolved|unresolved)');
    if ((c.name === 'UNRESOLVED') !== (res[0] === 'unresolved')) fail(where, 'name UNRESOLVED <=> resolution unresolved');
    if (apis.length === 0) fail(where, 'need at least one pqtrail:api');
    if ([...apis].sort().join('\n') !== apis.join('\n')) fail(where, 'pqtrail:api values must be sorted');
    const ks = props.filter((p) => p.name === 'pqtrail:keySize').map((p) => p.value);
    if (KEY_SIZE[c.name] ? ks.join() !== KEY_SIZE[c.name] : ks.length) fail(where, 'pqtrail:keySize mismatch');

    const id = JSON.stringify([c.name, cp, res[0]]);
    if (identities.has(id)) fail(where, 'two components with the same (name, cryptoProperties, resolution)');
    identities.add(id);

    const occ = c.evidence?.occurrences;
    if (c.evidence) checkKeys(where, c.evidence, KEYS.evidence, 'evidence');
    if (!Array.isArray(occ) || occ.length === 0) { fail(where, 'missing evidence.occurrences'); continue; }
    let prev = null;
    const occApis = new Set();
    for (const o of occ) {
      nOcc++;
      if (res[0] === 'unresolved') nUnresolved++; else nResolved++;
      const ow = `${where} @ ${o.location}:${o.line}:${o.offset}`;
      checkKeys(ow, o, KEYS.occurrence, 'occurrence');
      for (const k of ['location', 'symbol', 'additionalContext']) if (typeof o[k] !== 'string' || !o[k]) fail(ow, `occurrence.${k} missing`);
      for (const k of ['line', 'offset']) if (!Number.isInteger(o[k]) || o[k] < 1) fail(ow, `occurrence.${k} must be a 1-based integer`);
      occApis.add(String(o.additionalContext).split(' ')[0]);
      usedLocations.add(o.location);
      if (prev) {
        const cmp = prev.location.localeCompare(o.location) || prev.line - o.line || prev.offset - o.offset;
        if (cmp > 0) fail(ow, 'occurrences not sorted by (location, line, offset)');
      }
      prev = o;
      if (!sources.includes(o.location)) { fail(ow, 'location is not a source file of this example'); continue; }
      const src = fs.readFileSync(path.join(abs, o.location), 'utf8');
      const lines = src.split('\n');
      const line = lines[o.line - 1];
      if (line === undefined) { fail(ow, 'line does not exist'); continue; }
      if (o.offset > line.length) { fail(ow, 'offset beyond end of line'); continue; }
      const lineStart = lines.slice(0, o.line - 1).reduce((a, l) => a + l.length + 1, 0);
      const pos = lineStart + o.offset - 1;
      const kind = classify(src);
      if (kind[pos] !== 0) fail(ow, 'position is inside a comment or string');
      if (o.offset > 1 && /[\w$.]/.test(line[o.offset - 2])) fail(ow, 'offset is not at the start of an expression');
      const rest = src.slice(pos);
      const sym = o.symbol;
      if (sym.includes('().')) {
        // chained call: "<head>().<method>" -> head at offset, .method( later in the same statement
        const [head, method] = sym.split('().');
        if (!rest.startsWith(head)) fail(ow, `text at offset does not start with "${head}"`);
        const stmt = rest.slice(0, rest.indexOf(';') < 0 ? undefined : rest.indexOf(';'));
        if (!new RegExp(`\\.\\s*${method}\\s*\\(`).test(stmt)) fail(ow, `".${method}(" not found in the chained statement`);
      } else if (!new RegExp(`^${sym.replace(/[.$]/g, '\\$&')}\\s*\\(`).test(rest)) {
        fail(ow, `text at offset does not start with "${sym}(" (found "${line.slice(o.offset - 1, o.offset + 30)}")`);
      }
    }
    if ([...occApis].sort().join('\n') !== [...new Set(apis)].join('\n')) fail(where, 'pqtrail:api set differs from occurrence additionalContext set');
  }
  for (const loc of usedLocations) if (!fileComps.has(loc)) fail(W, `no file component for ${loc}`);
  for (const f of fileComps) if (!usedLocations.has(f)) fail(W, `file component ${f} has no occurrence`);

  for (const d of bom.dependencies || []) {
    checkKeys(W, d, KEYS.dependency, 'dependency');
    if (!refs.has(d.ref)) fail(W, `dependency ref ${d.ref} unknown`);
    for (const r of d.dependsOn || []) if (!refs.has(r)) fail(W, `dependsOn ${r} unknown`);
  }
}

console.log(`examples: ${dirs.length}`);
console.log(`occurrences: ${nOcc} (resolved ${nResolved}, unresolved ${nUnresolved})`);
console.log(`examples with no expected crypto components: ${nEmpty}`);
if (dirs.length < 44) fail('corpus', `only ${dirs.length} examples (need >= 44)`);
if (errors) {
  console.error(`${errors} error(s)`);
  process.exit(1);
}
console.log('OK');
