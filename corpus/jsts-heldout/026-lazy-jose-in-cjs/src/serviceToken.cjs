'use strict';

let cached;

async function loadSecret(readSecret) {
  cached ??= new TextEncoder().encode(await readSecret('service-token'));
  return cached;
}

async function mint(readSecret, audience) {
  const { SignJWT } = await import('jose');
  const builder = new SignJWT({ svc: true });
  builder.setAudience(audience);
  builder.setProtectedHeader({ alg: 'HS256' });
  return builder.sign(await loadSecret(readSecret));
}

async function check(readSecret, token) {
  const jose = await import('jose');
  return jose.jwtVerify(token, await loadSecret(readSecret), { algorithms: ['HS256'] });
}

module.exports = { mint, check };
