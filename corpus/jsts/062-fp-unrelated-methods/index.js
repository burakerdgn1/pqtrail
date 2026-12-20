const pdf = require('pdf-toolkit');
const git = require('simple-git')();

async function release(doc, checksumFile) {
  doc.sign('RSA-SHA256');
  pdf.encrypt(doc, { algorithm: 'aes-256-cbc' });
  await git.commit('chore: rotate sha256 checksums', checksumFile);
  return doc.hasher.digest('SHA-256');
}

module.exports = { release };
