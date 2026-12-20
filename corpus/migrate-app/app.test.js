'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const tls = require('node:tls');
const { contentDigest } = require('./hash');
const { generateTestKeyPair, signPayload, verifyPayload } = require('./sign');
const { startTls12Server } = require('./tls-server');

describe('migrate-app', () => {
  it('hashes a body with the current digest helper', () => {
    assert.equal(contentDigest('migrate-app'), 'dfd5d34630059bce291877c95f599967');
    assert.equal(contentDigest(''), 'd41d8cd98f00b204e9800998ecf8427e');
  });

  it('signs and verifies with a TEST-ONLY RSA keypair generated now', () => {
    const { privateKey, publicKey } = generateTestKeyPair();
    const payload = Buffer.from('f6-acceptance');
    const signature = signPayload(privateKey, payload);
    assert.equal(verifyPayload(publicKey, payload, signature), true);
    assert.equal(verifyPayload(publicKey, Buffer.from('other'), signature), false);
  });

  it('starts a TLS 1.2 server on 127.0.0.1', async () => {
    const started = await startTls12Server({ host: '127.0.0.1', port: 0 });
    try {
      const protocol = await new Promise((resolve, reject) => {
        const socket = tls.connect(
          {
            host: '127.0.0.1',
            port: started.port,
            rejectUnauthorized: false,
            minVersion: 'TLSv1.2',
            maxVersion: 'TLSv1.2',
          },
          () => {
            resolve(socket.getProtocol());
            socket.end();
          },
        );
        socket.on('error', reject);
      });
      assert.equal(started.host, '127.0.0.1');
      assert.equal(protocol, 'TLSv1.2');
    } finally {
      await started.close();
    }
  });
});
