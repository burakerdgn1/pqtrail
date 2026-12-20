import { createHmac, createHash } from 'node:crypto';

const settings = {
  chain: { algorithm: 'sha256', encoding: 'hex' },
  seal: { algorithm: 'sha512' },
} as const;

const {
  chain: { algorithm: chainAlgorithm, encoding },
  seal: { algorithm: sealAlgorithm, ...sealRest },
} = settings;

export interface AuditEntry {
  at: string;
  actor: string;
  action: string;
  previous: string;
}

export function link(entry: AuditEntry): string {
  const canonical = JSON.stringify(entry, Object.keys(entry).sort());
  return createHash(chainAlgorithm).update(canonical).digest(encoding);
}

export function seal(entries: readonly AuditEntry[], key: Uint8Array): string {
  const mac = createHmac(sealAlgorithm, key);
  entries.map(link).forEach((digest) => mac.update(digest));
  return mac.digest('base64');
}

export const sealMetadata = { ...sealRest, entries: 0 };
