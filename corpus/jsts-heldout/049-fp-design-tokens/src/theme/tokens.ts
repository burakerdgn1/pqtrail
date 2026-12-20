export interface Swatch {
  digest(input: string): string;
  encrypt?: never;
}

const swatch = (base: string): Swatch => ({ digest: (input) => `${base}-${input.toLowerCase()}` });

export const theme = {
  subtle: swatch('gray-100'),
  strong: swatch('gray-900'),
  hash: (name: string) => [...name].reduce((sum, ch) => (sum * 31 + ch.charCodeAt(0)) >>> 0, 7),
};
