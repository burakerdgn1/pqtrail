import * as nodeCrypto from 'node:crypto';
import { createReadStream, createWriteStream } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { createGzip } from 'node:zlib';

const multipartBoundary = () => `----form${nodeCrypto.randomBytes(12).toString('hex')}`;

export async function archive(source, target) {
  const digest = nodeCrypto.createHash('sha384');
  await pipeline(
    createReadStream(source),
    createGzip({ level: 9 }),
    async function* tee(chunks) {
      for await (const chunk of chunks) {
        digest.update(chunk);
        yield chunk;
      }
    },
    createWriteStream(target),
  );
  return digest.digest('hex');
}

export function dedupeKey(buffer) {
  return nodeCrypto.hash('sha3-512', buffer, 'base64url');
}

export function requestId() {
  return nodeCrypto.randomUUID();
}

export { multipartBoundary };
