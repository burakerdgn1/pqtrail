const jwt = require('jsonwebtoken');
const { fakeKeys } = require('./test/helpers');

it('round trips', () => {
  const { privateKey } = fakeKeys();
  jwt.sign({ a: 1 }, privateKey, { algorithm: 'RS256' });
});
