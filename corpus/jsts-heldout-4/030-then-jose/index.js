'use strict';

function boot() {
  return import('jose').then((jose) => {
    return jose.generateKeyPair('EdDSA');
  });
}

function bootJwt() {
  return import('jsonwebtoken').then(({ sign }) => {
    return sign({ sub: 'svc' }, 'test-only-not-a-secret');
  });
}

function describe() {
  return 'token bootstrap';
}

module.exports = { boot, bootJwt, describe };
