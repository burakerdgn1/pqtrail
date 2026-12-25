# 027-tls-returned-secure

TLS options returned from a function: min TLSv1 to max TLSv1.2, then `secureOptions` removes TLS 1.0 and 1.1, leaving TLS 1.2. A second server sets only `secureOptions`, which adds no version asset.
Category: tls
