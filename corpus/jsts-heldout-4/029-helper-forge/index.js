'use strict';

const { loadForge } = require('./load');

function hashNote(text) {
  const forge = loadForge();
  const md = forge.md.sha512.create();
  md.update(text);
  return md.digest().toHex();
}

function makeKey() {
  const forge = loadForge();
  return forge.pki.rsa.generateKeyPair({ bits: 4096 });
}

module.exports = { hashNote, makeKey };
