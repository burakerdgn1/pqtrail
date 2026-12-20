import { createHash, pbkdf2Sync } from 'node:crypto';
import * as shared from './shared/index.mjs';

const header = (type, size) => Buffer.from(`${type} ${size}\0`);

export function gitObjectId(type, body) {
  return createHash(shared.LEGACY).update(header(type, body.length)).update(body).digest('hex');
}

export function contentAddress(body) {
  return createHash(shared.names.CONTENT).update(body).digest('hex');
}

export function repositoryKey(passphrase, salt) {
  return pbkdf2Sync(passphrase, salt, shared.ITERATIONS, 32, shared.KDF_DIGEST);
}
