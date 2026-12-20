import * as nodeCrypto from 'node:crypto';

export function box(key, nonce, msg) {
  const c = nodeCrypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  const out = Buffer.concat([c.update(msg), c.final()]);
  return { out, tag: c.getAuthTag() };
}
