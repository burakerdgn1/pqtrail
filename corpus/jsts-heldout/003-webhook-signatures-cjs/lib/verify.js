'use strict';

const crypto = require('crypto');
const { SIGNATURE_DIGEST, LEGACY_PREFIX, TOLERANCE_SECONDS } = require('./constants');

function safeEqual(a, b) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && crypto.timingSafeEqual(left, right);
}

function verifyStripeStyle(rawBody, header, secret) {
  const parts = Object.fromEntries(header.split(',').map((kv) => kv.split('=')));
  if (Math.abs(Date.now() / 1000 - Number(parts.t)) > TOLERANCE_SECONDS) return false;
  const expected = crypto
    .createHmac(SIGNATURE_DIGEST, secret)
    .update(`${parts.t}.${rawBody}`)
    .digest('hex');
  return safeEqual(expected, parts.v1 || '');
}

function verifyGithubLegacy(rawBody, header, secret) {
  if (!header.startsWith(LEGACY_PREFIX)) return false;
  const mac = crypto.createHmac('sha1', secret).update(rawBody).digest('hex');
  return safeEqual(LEGACY_PREFIX + mac, header);
}

module.exports = { verifyStripeStyle, verifyGithubLegacy };
