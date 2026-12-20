# tr-02102-2

BSI TR-02102-2 (sürüm 2026-01, 27.01.2026) için Rego kuralları: TLS sürümleri, şifre takımları, anahtar değişim grupları. Paket `pqtrail.tr02102_2`, çıktı `data.pqtrail.tr02102_2.findings`. Girdi ve bulgu biçimi `tr-02102-1` ile aynıdır. Kullanım: `--policy tr-02102-2@2026-01` (algoritma varlıkları için `tr-02102-1` ile birlikte).

Dereceler pqtrail'in kendi yargısıdır. "Use up to 2031" yıl sonu (2031-12-31) demektir (3.1.1); tarih geçmişse derece `critical` olur. Doğrulanamayanlar `UNVERIFIED.md` içinde.

| Kural (`TR02102-2-`) | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TLS13 | TLS 1.3 | info | – | 3.2 (Table 2) | 6 |
| TLS12 | TLS 1.2 | low | 2031-12-31 | 3.2 (Table 2) | 6 |
| VERSION | TLS 1.0/1.1, SSL | high | – | 3.2 | 6 |
| SUITE | Tablo 13 takımı | info | – | 3.4.4 (Table 13) | 14 |
| SUITE-PERIOD | Tablo 3/4/5 takımı | low | 2026 / 2029 / 2031 sonu | 3.3.1.1–3.3.1.3 | 7–9 |
| CBC-ETM | listeli CBC takımı | low | – | 3.3.1, 3.3.4.5 | 8, 9, 11 |
| SUITE-NULL, -ANON, -EXPORT, -RC4 | ad sınıfı | critical | – | 3.3.1, 3.4.4 | 7, 14 |
| SUITE-3DES | DES / 3DES | high | – | 3.3.1, 3.4.4 | 7, 14 |
| SUITE-NOT-LISTED | tablolarda yok | medium | – | 1, 3.3.1, 3.4.4 | 4, 7, 14 |
| GROUP | secp/brainpool (2031), ffdhe3072/4096 (2029) | low | evet | 3.3.2, 3.4.2 (Tables 6, 10) | 9, 12 |
| GROUP-HYBRID | SecP256r1MLKEM768, SecP384r1MLKEM1024 | info | – | 3.1.3, 3.4.2 | 6, 12 |
| GROUP-NOT-LISTED | diğer gruplar (X25519, X448, X25519MLKEM768 vb.); "öneriler arasında değil, yasak değil" | low | – | 1, 3.3.2, 3.4.2 | 4, 9, 12 |
| GROUP-NOT-LISTED | 224 bitten küçük eğri, 2048 bitten küçük DH (RFC 9325 §4.5; "yasak değil" denmez) | medium | – | 1, 3.3.2, 3.4.2 | 4, 9, 12 |
| UNRESOLVED, VERSION-UNKNOWN, SUITE-UNRECOGNISED, NOTHING-STATED | değerlendirilemeyen | medium / low | – | pqtrail | – |

Test: `opa test policy/tr-02102-2` ve `opa check --strict policy/tr-02102-2`.
