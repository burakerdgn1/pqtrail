'use strict';

const webcrypto = globalThis.crypto ?? require('node:crypto').webcrypto;

async function sha256Hex(text) {
  const digest = await webcrypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Buffer.from(digest).toString('hex');
}

function nonce(size = 24) {
  return webcrypto.getRandomValues(new Uint8Array(size));
}

async function ctrKey() {
  return webcrypto.subtle.generateKey({ name: 'AES-CTR', length: 128 }, false, ['encrypt', 'decrypt']);
}

module.exports = { sha256Hex, nonce, ctrKey };
