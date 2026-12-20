import { createSecureServer } from 'node:http2';
import tls from 'node:tls';

const options = {
  ecdhCurve: 'X25519:prime256v1:secp384r1',
  sigalgs: 'RSA-PSS+SHA256:ECDSA+SHA256:ECDSA+SHA384:ed25519:rsa_pkcs1_sha256',
};

const server = createSecureServer(options);
server.listen(8443);

const groups = ['secp521r1', 'P-256'];
tls.createSecureContext({ ecdhCurve: groups.join(':') });
