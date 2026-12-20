export const settings = {
  cipher: process.env.STORAGE_CIPHER || 'aes-256-cbc',
  fips: process.env.FIPS === '1',
};
