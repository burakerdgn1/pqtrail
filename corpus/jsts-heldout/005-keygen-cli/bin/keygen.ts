#!/usr/bin/env node
import { generateKeyPairSync, type KeyObject } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { DEFAULT_RSA_BITS, EC_CURVE } from '../src/defaults.js';

type Pair = { publicKey: KeyObject; privateKey: KeyObject };
type Kind = 'rsa' | 'ec' | 'ed25519' | 'x25519';

const generators: Record<Kind, () => Pair> = {
  rsa: () =>
    generateKeyPairSync('rsa', {
      publicExponent: 0x10001,
      modulusLength: DEFAULT_RSA_BITS,
    }),
  ec: () => generateKeyPairSync('ec', { namedCurve: EC_CURVE }),
  ed25519: () => generateKeyPairSync('ed25519'),
  x25519: () => generateKeyPairSync('x25519'),
};

const { values } = parseArgs({
  options: {
    type: { type: 'string', default: 'ed25519' },
    out: { type: 'string', default: 'key' },
  },
});

const make = generators[values.type as Kind];
if (!make) {
  console.error(`unknown key type "${values.type}", expected one of ${Object.keys(generators).join(', ')}`);
  process.exit(2);
}
const { publicKey, privateKey } = make();
writeFileSync(`${values.out}.pem`, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
writeFileSync(`${values.out}.pub`, publicKey.export({ type: 'spki', format: 'pem' }));
