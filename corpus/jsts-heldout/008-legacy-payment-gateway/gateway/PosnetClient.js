import crypto from 'crypto';
import { request } from './http.js';

const ZERO_IV = Buffer.alloc(8, 0);

export default class PosnetClient {
  #terminalId;
  #terminalKey;

  constructor({ terminalId, terminalKey }) {
    this.#terminalId = terminalId;
    this.#terminalKey = terminalKey;
  }

  #encryptPan(pan) {
    const cipher = crypto.createCipheriv('des-ede3-cbc', this.#terminalKey, ZERO_IV);
    return cipher.update(pan, 'utf8', 'hex') + cipher.final('hex');
  }

  #decryptField(hex) {
    const decipher = crypto.createDecipheriv('DES-EDE3-CBC', this.#terminalKey, ZERO_IV);
    return decipher.update(hex, 'hex', 'utf8') + decipher.final('utf8');
  }

  #requestMac(fields) {
    const joined = [this.#terminalId, ...Object.values(fields)].join(';');
    return crypto.createHash('MD5').update(joined, 'latin1').digest('hex').toUpperCase();
  }

  async charge({ pan, amount, currency = 'TRY', orderId }) {
    const fields = { pan: this.#encryptPan(pan), amount: amount.toFixed(2), currency, orderId };
    const response = await request('/charge', { ...fields, mac: this.#requestMac(fields) });
    return { approved: response.code === '00', authCode: this.#decryptField(response.auth) };
  }
}
