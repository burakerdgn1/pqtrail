// Migration note: we used to call crypto.createHash('md5') here.
/*
 * Old implementation:
 *   const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
 *   jwt.sign(payload, secret, { algorithm: 'HS256' });
 */

/** @example crypto.subtle.digest('SHA-1', data) */
function slugify(text) {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, '-');
}

module.exports = { slugify };
