import * as tls from 'node:tls';
import { base } from './defaults.mjs';

tls.createSecureContext({ ...base, minVersion: 'TLSv1.3' });

tls.createSecureContext(base);

export function before(userOptions) {
  return tls.createServer({ ...userOptions, minVersion: 'TLSv1.2' });
}

export function after(userOptions) {
  return tls.connect({ minVersion: 'TLSv1.2', ...userOptions });
}
