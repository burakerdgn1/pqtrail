import { createHmac, createHash } from 'node:crypto';

export class RequestSigner {
  private static readonly DIGEST = 'sha384';
  private readonly scheme: string;

  constructor(private readonly secret: Buffer) {
    this.scheme = 'sha512';
  }

  sign(body: string): string {
    return createHmac(RequestSigner.DIGEST, this.secret).update(body).digest('hex');
  }

  signStrong(body: string): string {
    return createHmac(this.scheme, this.secret).update(body).digest('hex');
  }

  negotiate(body: string, peerPrefersOld: boolean): string {
    let digest = 'sha256';
    if (peerPrefersOld) digest = 'sha1';
    return createHash(digest).update(body).digest('hex');
  }
}
