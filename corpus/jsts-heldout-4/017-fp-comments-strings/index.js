'use strict';

// crypto.createHash('md5')
// crypto.createHmac('sha256', 'k')

const docs = "Call crypto.createHash('sha256') in production";
const tmpl = `crypto.randomBytes(16)`;

function help() {
  return docs + tmpl;
}

module.exports = { help };
