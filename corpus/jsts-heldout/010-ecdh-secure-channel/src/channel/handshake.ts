import { createCipheriv, createDecipheriv, createECDH, hkdfSync, randomFillSync } from 'node:crypto';
import type { ECDH } from 'node:crypto';

const CURVE = 'prime256v1';
const KEY_BITS = 128;
const INFO = Buffer.from('device-channel v1');

export interface Sealed {
  nonce: Buffer;
  body: Buffer;
  tag: Buffer;
}

export class SecureChannel {
  private readonly ecdh: ECDH = createECDH(CURVE);
  private key?: Buffer;

  get publicKey(): Buffer {
    return this.ecdh.getPublicKey();
  }

  start(): Buffer {
    return this.ecdh.generateKeys();
  }

  finish(peerPublicKey: Buffer, transcript: Buffer): this {
    const shared = this.ecdh.computeSecret(peerPublicKey);
    this.key = Buffer.from(hkdfSync('sha256', shared, transcript, INFO, KEY_BITS / 8));
    return this;
  }

  seal(plaintext: Buffer): Sealed {
    const nonce = randomFillSync(Buffer.alloc(12));
    const cipher = createCipheriv(`aes-${KEY_BITS}-gcm`, this.requireKey(), nonce);
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return { nonce, body, tag: cipher.getAuthTag() };
  }

  open({ nonce, body, tag }: Sealed): Buffer {
    const decipher = createDecipheriv(`aes-${KEY_BITS}-gcm`, this.requireKey(), nonce);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]);
  }

  private requireKey(): Buffer {
    if (!this.key) throw new Error('handshake not finished');
    return this.key;
  }
}
