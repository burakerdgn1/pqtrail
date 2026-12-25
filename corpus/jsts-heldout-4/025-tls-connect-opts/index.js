'use strict';

const tls = require('node:tls');
const options = require('./tls-options');

function dial() {
  return tls.connect(options);
}

function describe() {
  return options.host + ':' + options.port;
}

module.exports = { dial, describe };
