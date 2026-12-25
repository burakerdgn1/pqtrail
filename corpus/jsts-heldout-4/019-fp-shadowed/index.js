'use strict';

function run(crypto) {
  return crypto.createHash('sha256').update('row').digest('hex');
}

function jitter() {
  return Math.random();
}

function wrap(row) {
  return run({ createHash() { return { update() { return this; }, digest() { return row; } }; } });
}

module.exports = { run, jitter, wrap };
