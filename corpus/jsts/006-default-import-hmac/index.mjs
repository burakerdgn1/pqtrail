import crypto from 'node:crypto';

export function signWebhook(secret, body) {
  return crypto.createHmac('sha256', secret).update(body).digest('hex');
}

export function legacySignature(secret, body) {
  return crypto.createHmac('SHA1', secret).update(body).digest('base64');
}
