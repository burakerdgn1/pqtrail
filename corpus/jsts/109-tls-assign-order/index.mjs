import * as tls from 'node:tls';
import https from 'node:https';

const o = { minVersion: 'TLSv1.2' };
tls.createServer(o);
o.minVersion = 'TLSv1.3';
tls.connect(o);
o.minVersion = 'TLSv1';

const late = { port: 8443 };
https.createServer(late);
late.ciphers = 'RC4-SHA';

const removed = { minVersion: 'TLSv1.1', ecdhCurve: 'prime256v1' };
delete removed.minVersion;
tls.createSecureContext(removed);

const shared = {};
shared.maxVersion = 'TLSv1.1';

export function open(host) {
  const options = { host };
  options.minVersion = 'TLSv1.2';
  tls.connect(shared);
  return tls.connect(options);
}
