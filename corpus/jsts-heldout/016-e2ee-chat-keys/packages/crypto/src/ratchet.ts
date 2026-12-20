import { webcrypto as wc } from 'node:crypto';

const INFO = new TextEncoder().encode('chat/v2 message key');

export class Ratchet {
  #root: ArrayBuffer;

  private constructor(root: ArrayBuffer) {
    this.#root = root;
  }

  static async between(mine: wc.CryptoKey, theirs: wc.CryptoKey): Promise<Ratchet> {
    const bits = await wc.subtle.deriveBits({ name: 'ECDH', public: theirs }, mine, 384);
    return new Ratchet(bits);
  }

  async messageKey(counter: number): Promise<wc.CryptoKey> {
    const base = await wc.subtle.importKey('raw', this.#root, 'HKDF', false, ['deriveKey']);
    const salt = new Uint8Array(new Uint32Array([counter]).buffer);
    return wc.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-512', salt, info: INFO },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  }
}
