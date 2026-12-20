export const VAULT_CRYPTO = {
  cipher: 'aes-256-gcm',
  ivLength: 12,
  saltLength: 16,
  keyLength: 32,
  tagLength: 16,
} as const;

export type VaultCryptoConfig = typeof VAULT_CRYPTO;
