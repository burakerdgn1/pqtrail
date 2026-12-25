import type { Hash } from 'crypto';
import type { Cipher } from 'node:crypto';

type DigestName = 'sha256';

function label(h: Hash | Cipher, name: DigestName): string {
  return String(name) + ':' + String(typeof h);
}

function pick(): DigestName {
  return 'sha256';
}

export { label, pick };
