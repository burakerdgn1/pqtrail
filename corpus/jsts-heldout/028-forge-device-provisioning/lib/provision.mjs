import forge from 'node-forge';

const RSA_OPTIONS = { bits: 2048, workers: -1 };
const CIPHER = 'AES-GCM';

const generate = () =>
  new Promise((resolve, reject) => {
    forge.pki.rsa.generateKeyPair(RSA_OPTIONS, (err, pair) => (err ? reject(err) : resolve(pair)));
  });

function encryptBundle(bundle, key, iv) {
  const cipher = forge.cipher.createCipher(CIPHER, key);
  cipher.start({ iv, tagLength: 128 });
  cipher.update(forge.util.createBuffer(bundle, 'utf8'));
  cipher.finish();
  return { body: cipher.output.getBytes(), tag: cipher.mode.tag.getBytes() };
}

export function decryptLegacyBundle(hex, key) {
  const decipher = forge.cipher.createDecipher('3DES-ECB', key);
  decipher.start();
  decipher.update(forge.util.createBuffer(forge.util.hexToBytes(hex)));
  if (!decipher.finish()) throw new Error('bad bundle');
  return decipher.output.toString();
}

export async function provision(deviceId) {
  const { publicKey, privateKey } = await generate();
  const key = forge.random.getBytesSync(32);
  const iv = forge.random.getBytesSync(12);
  const bundle = JSON.stringify({ deviceId, privateKey: forge.pki.privateKeyToPem(privateKey) });
  return { deviceId, publicKey: forge.pki.publicKeyToPem(publicKey), key, iv, ...encryptBundle(bundle, key, iv) };
}

export const shortLivedPair = () => forge.pki.rsa.generateKeyPair(3072);
