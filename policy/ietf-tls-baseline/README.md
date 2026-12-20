# ietf-tls-baseline

IETF RFC'lerinin TLS için açıkça yasakladıkları (MUST NOT); başka hiçbir şey. Paket `pqtrail.ietf_tls_baseline`, sürüm 2022-11 (en yeni kaynak, RFC 9325). Kullanım: `--policy ietf-tls-baseline@2022-11`.

Dereceler pqtrail'in kendi yargısıdır. Son tarih yoktur. Bulgu yokluğu uyum anlamına gelmez (`UNVERIFIED.md`).

| Kural (`IETF-TLS-`) | Koşul | Derece | RFC, bölüm |
|---|---|---|---|
| RC4 | RC4 takımı | critical | 7465 §2 |
| SSL3 | SSL 3.0 | critical | 7568 §3 |
| TLS10 | TLS 1.0 | high | 8996 §4 |
| TLS11 | TLS 1.1 | high | 8996 §5 |
| SSL2 | SSL 2.0 | critical | 9325 §3.1.1 |
| NULL | NULL şifrelemeli takım | critical | 9325 §4.1 |
| WEAK | 112 bitten zayıf takım (EXPORT, DES) | critical | 9325 §4.1 |
| CURVE | 224 bitten küçük eğri | high | 9325 §4.5 |

Kaynak metinler ve SHA-256: `docs/sources/RFC-*.txt`, `docs/sources/SHA256SUMS`.
