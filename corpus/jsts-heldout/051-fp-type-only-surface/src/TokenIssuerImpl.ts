import { TokenIssuer, type CryptoPort } from './ports';

export class OpaqueTokenIssuer extends TokenIssuer {
  protected readonly algorithm = 'ES256';

  constructor(port: CryptoPort) {
    super(port);
  }

  issue(subject: string): string {
    return this.port.sign({ subject }, { algorithm: 'RS256' });
  }
}
