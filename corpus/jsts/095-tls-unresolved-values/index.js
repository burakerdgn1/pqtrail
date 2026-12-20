const tls = require('tls');

tls.createServer({
  minVersion: process.env.TLS_MIN,
  maxVersion: 'TLSv1.3',
});

tls.createSecureContext({ ciphers: process.env.TLS_CIPHERS || 'AES128-SHA' });

function connect(host, cfg) {
  return tls.connect({ host, port: 443, ecdhCurve: cfg.curve, sigalgs: cfg.sigalgs });
}

tls.createSecureContext({ ecdhCurve: 'auto' });

module.exports = { connect };
