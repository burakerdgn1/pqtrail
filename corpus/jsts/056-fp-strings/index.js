const docs = "Call crypto.createHash('sha1') to reproduce the legacy digest.";
const snippet = `const key = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });`;
const settings = { algorithm: 'RS256', cipher: 'aes-128-ecb', hash: 'md5' };

function describe() {
  console.warn('sha1 and md5 are deprecated; createCipheriv("rc4") is forbidden');
  return JSON.stringify({ docs, snippet, settings });
}

module.exports = { describe };
