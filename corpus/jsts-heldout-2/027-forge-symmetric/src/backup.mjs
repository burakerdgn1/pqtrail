import forge from 'node-forge';

export function deriveBackupKey(passphrase, salt) {
  return forge.pkcs5.pbkdf2(passphrase, salt, 100000, 32, 'sha256');
}

export function encryptBackup(key, data) {
  const iv = forge.random.getBytesSync(16);
  const cipher = forge.cipher.createCipher('AES-CBC', key);
  cipher.start({ iv });
  cipher.update(forge.util.createBuffer(data));
  cipher.finish();
  return iv + cipher.output.getBytes();
}

export function oldDecryptor(key) {
  return forge.cipher.createDecipher('3DES-CBC', key);
}

export function tag(key, data) {
  const h = forge.hmac.create();
  h.start('sha256', key);
  h.update(data);
  return h.digest().toHex();
}
