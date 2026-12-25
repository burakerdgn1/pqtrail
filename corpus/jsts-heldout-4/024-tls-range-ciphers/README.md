# 024-tls-range-ciphers

`tls.createServer` with min TLSv1.2 and max TLSv1.3 reports TLS 1.2 and TLS 1.3. The OpenSSL cipher maps to an IANA suite; `HIGH` and `!aNULL` are not suites. `ecdhCurve` yields ECDH-P-256 and X25519.
Category: tls
