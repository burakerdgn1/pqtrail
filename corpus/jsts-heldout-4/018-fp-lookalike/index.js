'use strict';

const crypto = require('./crypto');

function tag(text) {
  return crypto.createHash('sha256').digest();
}

function label(text) {
  return 'tag:' + tag(text);
}

module.exports = { tag, label };
