import * as jose from 'jose';

const ALG = 'HS384';
const ENC = 'A256GCM';
const ISSUER = 'urn:shop:web';

export class CookieSession {
  constructor(signingSecret, encryptionKey) {
    this.signingSecret = signingSecret;
    this.encryptionKey = encryptionKey;
  }

  sign(claims) {
    const jwt = new jose.SignJWT(claims)
      .setIssuedAt()
      .setIssuer(ISSUER)
      .setProtectedHeader({ alg: ALG, typ: 'JWT' })
      .setExpirationTime('2h');
    return jwt.sign(this.signingSecret);
  }

  seal(claims) {
    return new jose.EncryptJWT(claims)
      .setProtectedHeader({ alg: 'dir', enc: ENC })
      .setIssuedAt()
      .encrypt(this.encryptionKey);
  }

  async unseal(cookie) {
    const { payload } = await jose.jwtDecrypt(cookie, this.encryptionKey, {
      keyManagementAlgorithms: ['dir'],
      contentEncryptionAlgorithms: [ENC],
    });
    return payload;
  }
}
