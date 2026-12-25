'use strict';

const tls = require('tls');
const http = require('http');
const https = require('https');

function startPlain() {
  return http.createServer((req, res) => {
    res.end('plain');
  });
}

function startTls() {
  return tls.createServer({
    key: 'test-only-not-a-secret',
    cert: 'test-only-not-a-secret',
    minVersion: 'TLSv1.2',
    maxVersion: 'TLSv1.2',
    ciphers: process.env.TLS_CIPHERS
  });
}

function startHttps() {
  return https.createServer({
    key: 'test-only-not-a-secret',
    cert: 'test-only-not-a-secret',
    minVersion: 'TLSv1.3',
    maxVersion: 'TLSv1.3'
  });
}

module.exports = { startPlain, startTls, startHttps };
