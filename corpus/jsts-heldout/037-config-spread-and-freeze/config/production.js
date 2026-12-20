const base = require('./base');

module.exports = {
  ...base,
  digest: 'sha512',
  cipher: 'aes-256-cbc',
  keyBytes: 32,
};
