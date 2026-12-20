import { REGISTRY } from './algorithms';

export async function verifyWithJwk(jwk: JsonWebKey, signature: BufferSource, data: BufferSource): Promise<boolean> {
  const algorithm = REGISTRY[jwk.alg ?? ''];
  if (!algorithm) throw new TypeError(`unsupported alg: ${jwk.alg}`);
  const { importParams, verifyParams } = algorithm;
  const key = await crypto.subtle.importKey('jwk', jwk, importParams, false, ['verify']);
  return crypto.subtle.verify(verifyParams, key, signature, data);
}

export async function thumbprints(jwk: JsonWebKey, algorithms: readonly string[] = ['SHA-1', 'SHA-256']) {
  const data = new TextEncoder().encode(JSON.stringify({ kty: jwk.kty, x: jwk.x, y: jwk.y }));
  return Promise.all(algorithms.map((name) => crypto.subtle.digest(name, data)));
}
