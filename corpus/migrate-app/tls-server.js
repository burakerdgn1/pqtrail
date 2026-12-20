'use strict';

const crypto = require('node:crypto');
const tls = require('node:tls');
const { selfSignedCertPem } = require('./selfsigned');

const HOST = '127.0.0.1';
const DEFAULT_PORT = 18443;

// Local TLS 1.2 helper for the F6 demo. Classical ECDHE group is enough.
// Certificate and key exist only in memory for this process.
function startTls12Server(options) {
  const opts = options || {};
  const host = opts.host || HOST;
  const port = opts.port == null ? 0 : opts.port;
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const key = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const cert = selfSignedCertPem(privateKey, publicKey, 'localhost');
  const server = tls.createServer(
    {
      key,
      cert,
      minVersion: 'TLSv1.2',
      maxVersion: 'TLSv1.2',
      ecdhCurve: 'prime256v1',
    },
    (socket) => {
      socket.end('ok');
    },
  );
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      resolve({
        server,
        host,
        port: addr.port,
        close() {
          return new Promise((res, rej) => {
            server.close((err) => (err ? rej(err) : res()));
          });
        },
      });
    });
  });
}

module.exports = { startTls12Server, HOST, DEFAULT_PORT };

if (require.main === module) {
  const port = Number(process.argv[2] || process.env.PORT || DEFAULT_PORT);
  startTls12Server({ host: HOST, port })
    .then((started) => {
      process.stdout.write(
        'listening ' + started.host + ':' + started.port + ' TLSv1.2\n',
      );
    })
    .catch((err) => {
      process.stderr.write(String(err && err.message ? err.message : err) + '\n');
      process.exit(1);
    });
}
