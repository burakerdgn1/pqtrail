const forge = require('node-forge');

function aesCbc(key, iv, bytes) {
  const cipher = forge.cipher.createCipher('AES-CBC', key);
  cipher.start({ iv });
  cipher.update(forge.util.createBuffer(bytes));
  cipher.finish();
  return cipher.output.getBytes();
}

function tripleDesEcb(key, bytes) {
  const cipher = forge.cipher.createCipher('3DES-ECB', key);
  cipher.start();
  cipher.update(forge.util.createBuffer(bytes));
  cipher.finish();
  return cipher.output.getBytes();
}

module.exports = { aesCbc, tripleDesEcb };
