// Do not use crypto.createHash('md5') for passwords.
/*
 * Previous: crypto.createHmac('sha1', key)
 * jwt.sign(payload, secret, { algorithm: 'HS256' });
 */

/** @example crypto.subtle.digest('SHA-1', data) */
function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

module.exports = { normalizeEmail };
