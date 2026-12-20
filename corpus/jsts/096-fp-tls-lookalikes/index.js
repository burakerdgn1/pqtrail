const http = require('node:http');
const http2 = require('node:http2');
const net = require('node:net');
const nodeTls = require('node:tls');
const mqtt = require('./client');

const look = { minVersion: 'TLSv1', ciphers: 'RC4-SHA', ecdhCurve: 'secp256k1' };
mqtt.configure(look);
http.createServer(look);
http2.createServer(look);
net.connect({ port: 80, ...look });

const tls = { createServer: (o) => o, connect: (o) => o };
tls.createServer(look);
tls.connect({ maxVersion: 'TLSv1.1' });

nodeTls.connect({ host: 'example.com', port: 443, rejectUnauthorized: true });

module.exports = (options) => nodeTls.createServer(options);
