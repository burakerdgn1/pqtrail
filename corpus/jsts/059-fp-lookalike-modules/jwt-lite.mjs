// Not jsonwebtoken: builds an unsigned debug token.
export default {
  sign: (payload, _key, opts) => `${opts.algorithm}.${JSON.stringify(payload)}`,
};
