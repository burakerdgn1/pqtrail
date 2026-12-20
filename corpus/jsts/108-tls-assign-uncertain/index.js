const tls = require('tls');

const a = { minVersion: 'TLSv1.2' };
if (process.env.LEGACY) a.minVersion = 'TLSv1';
tls.createServer(a);

const b = {};
b.ciphers = process.env.CIPHERS;
b.maxVersion = 'TLSv1.3';
tls.createSecureContext(b);

const c = {};
if (process.env.STRONG) {
  c.ecdhCurve = 'secp521r1';
}
tls.createServer(c);

const d = { ciphers: 'AES128-SHA' };
d.ciphers += ':RC4-SHA';
tls.connect(d);

const e = { port: 8443 };
const harden = () => { e.minVersion = 'TLSv1.2'; };
harden();
tls.connect(e);

const g = { minVersion: 'TLSv1.1' };
if (process.env.OLD) g.minVersion = 'TLSv1';
g.minVersion = 'TLSv1.3';
tls.createSecureContext(g);
