export async function exportWrapped(dataKey: CryptoKey, kek: CryptoKey): Promise<ArrayBuffer> {
  return crypto.subtle.wrapKey('raw', dataKey, kek, 'AES-KW');
}
