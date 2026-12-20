const https = require('node:https');
const tls = require('node:tls');
const { constants } = require('node:crypto');

const legacyOff = constants.SSL_OP_NO_TLSv1 | constants.SSL_OP_NO_TLSv1_1;

https.createServer({
  minVersion: 'TLSv1',
  maxVersion: 'TLSv1.3',
  secureOptions: legacyOff,
});

tls.createSecureContext({ secureOptions: constants.SSL_OP_NO_TLSv1 });

tls.createServer({
  secureOptions: constants.SSL_OP_NO_SSLv3 | constants.SSL_OP_CIPHER_SERVER_PREFERENCE,
});
