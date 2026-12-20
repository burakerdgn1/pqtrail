import crypto from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { DIGESTS } from './config.js';

export async function describeAsset(path) {
  const body = await readFile(path);
  const etag = crypto.createHash(DIGESTS.etag).update(body).digest('hex');
  const sri = crypto.createHash(DIGESTS.integrity).update(body).digest('base64');
  return { etag: `W/"${etag}"`, integrity: `sha384-${sri}`, id: crypto.randomUUID() };
}
