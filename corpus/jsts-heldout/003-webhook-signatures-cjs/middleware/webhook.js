'use strict';

const { verifyStripeStyle, verifyGithubLegacy } = require('../lib/verify');

const VERIFIERS = {
  stripe: { header: 'stripe-signature', verify: verifyStripeStyle },
  github: { header: 'x-hub-signature', verify: verifyGithubLegacy },
};

module.exports = function webhook(provider, secret) {
  const { header, verify } = VERIFIERS[provider];
  return (req, res, next) => {
    const signature = req.get(header);
    if (!signature || !verify(req.rawBody, signature, secret)) {
      return res.status(401).json({ error: 'invalid signature' });
    }
    return next();
  };
};
