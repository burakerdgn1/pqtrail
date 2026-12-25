'use strict';

const tls = require('tls');

const options = {
  key: 'test-only-not-a-secret',
  cert: 'test-only-not-a-secret',
  minVersion: 'TLSv1.2',
  maxVersion: 'TLSv1.3',
  ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:HIGH:!aNULL',
  ecdhCurve: 'prime256v1:X25519'
};

function start() {
  return tls.createServer(options, (sock) => {
    sock.end('ok');
  });
}

module.exports = { start };
