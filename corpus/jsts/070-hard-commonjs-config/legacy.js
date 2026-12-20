exports.DIGEST = 'md5';
if (process.env.FIPS) {
  exports.KDF_DIGEST = 'sha256';
}
