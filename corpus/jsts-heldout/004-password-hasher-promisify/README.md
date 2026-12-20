# 004-password-hasher-promisify

Category: node-crypto. Promisified KDFs, the usual way to call them in async code, including an aliased import.

Contract gap: CONVENTIONS does not say where a `util.promisify` wrapper is counted. Expected at each call of the promisified function (that call carries the parameters), not at `promisify(...)`.
