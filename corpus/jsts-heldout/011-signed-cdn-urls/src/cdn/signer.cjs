const { createSign, createVerify, createPrivateKey } = require('node:crypto');
const fs = require('node:fs');

const ALGORITHMS = {
  cloudfront: 'RSA-SHA1',
  partner: 'RSA-SHA512',
};

const toUrlSafe = (b64) => b64.replace(/\+/g, '-').replace(/=/g, '_').replace(/\//g, '~');

class CdnSigner {
  constructor(keyPairId, keyFile) {
    this.keyPairId = keyPairId;
    this.privateKey = createPrivateKey(fs.readFileSync(keyFile));
  }

  signUrl(url, expires) {
    const policy = JSON.stringify({
      Statement: [{ Resource: url, Condition: { DateLessThan: { AWS4EpochTime: expires } } }],
    });
    const signer = createSign(ALGORITHMS.cloudfront);
    signer.update(policy);
    const signature = toUrlSafe(signer.sign(this.privateKey, 'base64'));
    const glue = url.includes('?') ? '&' : '?';
    return `${url}${glue}Expires=${expires}&Signature=${signature}&Key-Pair-Id=${this.keyPairId}`;
  }

  static verifyPartnerCallback(body, signature, partnerPublicKey) {
    return createVerify(ALGORITHMS.partner)
      .update(body)
      .verify(partnerPublicKey, signature, 'base64');
  }
}

module.exports = CdnSigner;
