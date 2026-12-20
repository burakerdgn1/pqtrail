import * as crypto from 'node:crypto';

enum Digest {
  Content = 'sha256',
  Legacy = 'sha1',
}

export class Vault {
  static readonly KDF = 'sha512';
  private readonly cipher = 'aes-256-gcm';
  #mac: string;

  constructor(private readonly tagDigest: string) {
    this.#mac = Digest.Content;
  }

  seal = (k: Buffer, iv: Buffer) => crypto.createCipheriv(this.cipher, k, iv);
  key = (p: string, s: Buffer) => crypto.pbkdf2Sync(p, s, 210000, 32, Vault.KDF);
  mac = (k: Buffer) => crypto.createHmac(this.#mac, k);
  id = (d: Buffer) => crypto.createHash(Digest['Legacy']).update(d);
  // Given by the caller of the constructor: unknown here.
  tag = (d: Buffer) => crypto.createHash(this.tagDigest).update(d);
}
