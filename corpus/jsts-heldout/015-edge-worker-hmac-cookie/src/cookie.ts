const ALGORITHM: HmacImportParams = { name: 'HMAC', hash: 'SHA-256' };

const importSecret = (secret: string, usages: KeyUsage[]): Promise<CryptoKey> =>
  crypto.subtle.importKey('raw', new TextEncoder().encode(secret), ALGORITHM, false, usages);

const toHex = (buf: ArrayBuffer) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (hex: string) => Uint8Array.from(hex.match(/../g) ?? [], (h) => parseInt(h, 16));

export async function signValue(value: string, secret: string): Promise<string> {
  const key = await importSecret(secret, ['sign']);
  const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(value));
  return `${value}.${toHex(mac)}`;
}

export async function unsignValue(signed: string, secret: string): Promise<string | null> {
  const dot = signed.lastIndexOf('.');
  if (dot < 0) return null;
  const value = signed.slice(0, dot);
  const key = await importSecret(secret, ['verify']);
  const ok = await crypto.subtle.verify(ALGORITHM.name, key, fromHex(signed.slice(dot + 1)), new TextEncoder().encode(value));
  return ok ? value : null;
}
