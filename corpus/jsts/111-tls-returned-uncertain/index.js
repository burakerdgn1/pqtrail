const tls = require('tls');
const vendor = require('some-config');

function byEnv() {
  if (process.env.LEGACY) {
    return { minVersion: 'TLSv1', ciphers: 'AES128-SHA' };
  }
  return { minVersion: 'TLSv1.2', ciphers: 'AES128-SHA', ecdhCurve: 'X25519' };
}

const byParam = (version) => ({ minVersion: version, maxVersion: 'TLSv1.3' });
const merged = (overrides) => ({ ecdhCurve: 'secp384r1', ...overrides });
const fromCall = () => ({ ciphers: vendor.suites() });
const external = () => vendor.load();

tls.createServer(byEnv());
tls.createServer(byParam('TLSv1.2'));
tls.connect(fromCall());
tls.connect(external());

function serve(user) {
  return tls.createSecureContext(merged(user));
}

module.exports = { serve };
