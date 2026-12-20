export async function digestAs(algorithm: AlgorithmIdentifier, data: BufferSource): Promise<ArrayBuffer> {
  return crypto.subtle.digest(algorithm, data);
}

export async function encryptAs(params: AesGcmParams | RsaOaepParams, key: CryptoKey, data: BufferSource) {
  return crypto.subtle.encrypt(params, key, data);
}
