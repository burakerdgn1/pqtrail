# 022-refresh-tokens-default-alg

Category: jsonwebtoken. Express router without an `algorithm` option: the library default HS256 applies (resolved per CONVENTIONS section 5), in callback, options and two-argument form. `jwt.decode` is not counted.

Contract gap: `promisify(jwt.verify)` is counted at the call of the promisified function, as in 004.
