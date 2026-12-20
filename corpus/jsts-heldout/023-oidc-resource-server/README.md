# 023-oidc-resource-server

Category: jose. OIDC resource server: algorithm names are nested `as const` properties placed in an array inside a typed options object that is then spread. One call has an explicit type argument (`jwtVerify<T>(...)`).
`createRemoteJWKSet` loads keys and is not counted.
