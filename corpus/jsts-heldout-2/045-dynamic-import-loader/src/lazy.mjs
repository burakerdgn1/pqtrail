import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const legacy = require('node:crypto');

export async function fingerprint(data) {
  const { createHash } = await import('node:crypto');
  return createHash('sha256').update(data).digest('hex');
}

export const nonce = () => legacy.randomBytes(8);

export const crc = (data) => legacy.createHash('md5').update(data).digest('hex');
