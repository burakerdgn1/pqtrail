import type { Hash, CipherGCM } from 'node:crypto';
import type { JWTPayload } from 'jose';
import { getCiphers, getCurves, randomUUID, randomInt, timingSafeEqual } from 'node:crypto';

export type Digester = Hash | CipherGCM;

export function diagnostics(a: Buffer, b: Buffer, payload: JWTPayload) {
  return {
    ciphers: getCiphers().length,
    curves: getCurves(),
    id: randomUUID(),
    pick: randomInt(10),
    jitter: Math.random(),
    same: timingSafeEqual(a, b),
    sub: payload.sub,
  };
}
