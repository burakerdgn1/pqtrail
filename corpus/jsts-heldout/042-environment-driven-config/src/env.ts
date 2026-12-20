const read = (name: string, fallback: string): string => process.env[name] ?? fallback;

export const env = {
  digest: read('APP_DIGEST', 'sha256'),
  cipher: process.env.APP_CIPHER || 'aes-256-gcm',
  jwtAlgorithm: read('APP_JWT_ALG', 'HS256'),
};
