export class SignJWT {
  private header: Record<string, string> = {};
  constructor(private readonly claims: Record<string, unknown>) {}

  setProtectedHeader(header: Record<string, string>): this {
    this.header = header;
    return this;
  }

  preview(): string {
    return JSON.stringify({ header: this.header, claims: this.claims }, null, 2);
  }
}

export const jwtVerify = (token: string) => token.split('.').length === 3;
