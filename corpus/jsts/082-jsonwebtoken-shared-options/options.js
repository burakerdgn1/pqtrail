const ALGORITHMS = ['RS256', 'PS256'];

module.exports = {
  ALGORITHMS,
  signOptions: { algorithm: 'RS256', expiresIn: '15m' },
  verifyOptions: { algorithms: [...ALGORITHMS, 'ES256'], issuer: 'example' },
};
