# 028-tls-env-http

`http.createServer` is not TLS. `tls.createServer` has a resolved TLS 1.2 range and unresolved env ciphers. `https.createServer` reports TLS 1.3.
Category: tls
