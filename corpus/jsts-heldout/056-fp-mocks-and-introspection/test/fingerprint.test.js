import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash, randomBytes } from './fakes/crypto.js';

const fingerprint = (crypto, value) => crypto.createHash('sha256').update(value).digest('hex');

test('uses the injected crypto', () => {
  assert.equal(fingerprint({ createHash, randomBytes }, 'x'), 'fake-sha256');
  assert.equal(randomBytes(2).toString('hex'), '0707');
  assert.equal(createHash('md5').digest(), 'fake-md5');
});
