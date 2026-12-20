import crypto from 'node:crypto';
import { createReadStream } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { DigestAlgorithm, MacAlgorithm } from './algorithms';

export interface FileChecksums {
  contentMd5: string;
  sha256: string;
}

export async function checksumFile(file: string): Promise<FileChecksums> {
  const md5 = crypto.createHash(DigestAlgorithm.Md5);
  const sha256 = crypto.createHash(DigestAlgorithm.Sha256);
  await Promise.all([
    pipeline(createReadStream(file), md5),
    pipeline(createReadStream(file), sha256),
  ]);
  return { contentMd5: md5.digest('base64'), sha256: sha256.digest('hex') };
}

export function tagManifest(manifest: object, key: Buffer): string {
  return crypto.createHmac(MacAlgorithm.Default, key).update(JSON.stringify(manifest)).digest('base64');
}

export function describe(algorithm: DigestAlgorithm): string {
  switch (algorithm) {
    case DigestAlgorithm.Md5:
      return 'legacy checksum, not for integrity';
    default:
      return `digest ${algorithm}`;
  }
}
