const tls = require('node:tls');
const { createSecureContext } = require('tls');

tls.connect(443, 'api.example.com', {
  ciphers: 'TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES128-GCM-SHA256:HIGH:!RC4:!aNULL',
});

createSecureContext({ ciphers: 'RC4-SHA:DES-CBC3-SHA:@SECLEVEL=0' });

tls.connect({ host: 'example.com', port: 443, ciphers: 'DEFAULT:!MD5:-3DES' });
