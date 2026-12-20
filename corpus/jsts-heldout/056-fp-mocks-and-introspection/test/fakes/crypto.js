export const createHash = (algorithm) => ({
  update: () => createHash(algorithm),
  digest: () => `fake-${algorithm}`,
});

export const randomBytes = (size) => Buffer.alloc(size, 7);
