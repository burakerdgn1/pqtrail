'use strict';

const tls = require('tls');
const crypto = require('crypto');

function buildSecure() {
  return {
    key: 'test-only-not-a-secret',
    cert: 'test-only-not-a-secret',
    minVersion: 'TLSv1',
    maxVersion: 'TLSv1.2',
    secureOptions: crypto.constants.SSL_OP_NO_TLSv1 | crypto.constants.SSL_OP_NO_TLSv1_1
  };
}

function startMain() {
  return tls.createServer(buildSecure());
}

function startFlagsOnly() {
  return tls.createServer({
    key: 'test-only-not-a-secret',
    cert: 'test-only-not-a-secret',
    secureOptions: crypto.constants.SSL_OP_NO_TLSv1
  });
}

module.exports = { startMain, startFlagsOnly };
