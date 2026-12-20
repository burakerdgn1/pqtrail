import f, { cjs } from './libs.mjs';

export function digest(data) {
  const md = f.md.sha256.create();
  md.update(data);
  return md.digest().toHex();
}

export const fingerprint = (data) => cjs.MD5(data).toString();
