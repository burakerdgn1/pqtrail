// OpenSSL cipher suite names and their IANA names (RFC 5246, 5288, 5289, 7905 and others).

import { table } from './algorithms.js';

/** OpenSSL bulk cipher and MAC part -> IANA part. */
const BULK: Record<string, string> = table({
  'AES128-GCM-SHA256': 'AES_128_GCM_SHA256',
  'AES256-GCM-SHA384': 'AES_256_GCM_SHA384',
  'AES128-SHA256': 'AES_128_CBC_SHA256',
  'AES256-SHA256': 'AES_256_CBC_SHA256',
  'AES256-SHA384': 'AES_256_CBC_SHA384',
  'AES128-SHA': 'AES_128_CBC_SHA',
  'AES256-SHA': 'AES_256_CBC_SHA',
  'AES128-CCM': 'AES_128_CCM',
  'AES256-CCM': 'AES_256_CCM',
  'AES128-CCM8': 'AES_128_CCM_8',
  'AES256-CCM8': 'AES_256_CCM_8',
  'CHACHA20-POLY1305': 'CHACHA20_POLY1305_SHA256',
  'CAMELLIA128-SHA': 'CAMELLIA_128_CBC_SHA',
  'CAMELLIA256-SHA': 'CAMELLIA_256_CBC_SHA',
  'CAMELLIA128-SHA256': 'CAMELLIA_128_CBC_SHA256',
  'CAMELLIA256-SHA256': 'CAMELLIA_256_CBC_SHA256',
  'CAMELLIA256-SHA384': 'CAMELLIA_256_CBC_SHA384',
  'ARIA128-GCM-SHA256': 'ARIA_128_GCM_SHA256',
  'ARIA256-GCM-SHA384': 'ARIA_256_GCM_SHA384',
  'DES-CBC3-SHA': '3DES_EDE_CBC_SHA',
  'DES-CBC-SHA': 'DES_CBC_SHA',
  'RC4-SHA': 'RC4_128_SHA',
  'RC4-MD5': 'RC4_128_MD5',
  'SEED-SHA': 'SEED_CBC_SHA',
  'IDEA-CBC-SHA': 'IDEA_CBC_SHA',
  'NULL-SHA': 'NULL_SHA',
  'NULL-SHA256': 'NULL_SHA256',
  'NULL-SHA384': 'NULL_SHA384',
  'NULL-MD5': 'NULL_MD5',
});

/** OpenSSL key exchange prefix -> IANA. Longer prefixes are tried first. */
const EXCHANGE: [string, string][] = [
  ['ECDHE-ECDSA-', 'ECDHE_ECDSA'],
  ['ECDHE-RSA-', 'ECDHE_RSA'],
  ['ECDHE-PSK-', 'ECDHE_PSK'],
  ['ECDH-ECDSA-', 'ECDH_ECDSA'],
  ['ECDH-RSA-', 'ECDH_RSA'],
  ['DHE-RSA-', 'DHE_RSA'],
  ['EDH-RSA-', 'DHE_RSA'],
  ['DHE-DSS-', 'DHE_DSS'],
  ['EDH-DSS-', 'DHE_DSS'],
  ['DHE-PSK-', 'DHE_PSK'],
  ['RSA-PSK-', 'RSA_PSK'],
  ['DH-RSA-', 'DH_RSA'],
  ['DH-DSS-', 'DH_DSS'],
  ['AECDH-', 'ECDH_anon'],
  ['ADH-', 'DH_anon'],
  ['PSK-', 'PSK'],
  ['', 'RSA'],
];

const IANA = /^TLS_[A-Z0-9]+(?:_(?:[A-Z0-9]+|anon))*$/;

/** The IANA name of a part that names one suite; undefined for group words and unknown text. */
export function opensslSuite(token: string): string | undefined {
  if (token.length > 80) return undefined;
  if (IANA.test(token)) return token.includes('_WITH_') || /^TLS_(?:AES|CHACHA20|SM4)_/.test(token) ? token : undefined;
  for (const [prefix, exchange] of EXCHANGE) {
    if (!token.startsWith(prefix)) continue;
    const bulk = BULK[token.slice(prefix.length)];
    if (bulk !== undefined) return `TLS_${exchange}_WITH_${bulk}`;
  }
  return undefined;
}
