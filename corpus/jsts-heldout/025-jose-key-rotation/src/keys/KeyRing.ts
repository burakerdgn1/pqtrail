import { calculateJwkThumbprint, exportJWK, generateKeyPair, SignJWT } from 'jose';
import type { JWK, JWTPayload, KeyLike } from 'jose';

enum JwsAlg {
  Primary = 'EdDSA',
  Compat = 'PS256',
}

interface RingEntry {
  kid: string;
  privateKey: KeyLike;
  jwk: JWK;
}

export class KeyRing {
  private current?: RingEntry;
  private compat?: RingEntry;

  async rotate(): Promise<void> {
    const primary = await generateKeyPair(JwsAlg.Primary, { extractable: true });
    this.current = await this.entry(primary);
    const compat = await generateKeyPair(JwsAlg.Compat, { extractable: true, modulusLength: 3072 });
    this.compat = await this.entry(compat);
  }

  async sign(payload: JWTPayload): Promise<string> {
    if (!this.current) await this.rotate();
    const { kid, privateKey } = this.current!;
    return await new SignJWT(payload).setProtectedHeader({ alg: JwsAlg.Primary, kid }).setIssuedAt().sign(privateKey);
  }

  get jwks(): { keys: JWK[] } {
    return { keys: [this.current, this.compat].flatMap((e) => (e ? [e.jwk] : [])) };
  }

  private async entry(pair: { publicKey: KeyLike; privateKey: KeyLike }): Promise<RingEntry> {
    const jwk = await exportJWK(pair.publicKey);
    return { kid: await calculateJwkThumbprint(jwk), privateKey: pair.privateKey, jwk };
  }
}
