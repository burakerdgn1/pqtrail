# F3 ölçümü: anahtar dosyası, TLS ve imaj tarayıcıları (16.12.2026, ilk kullanım)

Komut: `PQTRAIL_MEASURE=1 go test -count=1 -run TestMeasureSources -v ./cmd/pqtrail/` (ayrıntı için `=details`). Eşik: recall ≥ 0,90, precision ≥ 0,95. Korpusu yazan ajan tarayıcı kodunu görmedi (aynı model ailesi). Tarayıcılar sonuca göre ayarlanmadı.

| Kaynak | Bölüm | TP/FP/FN | Precision | Recall |
|---|---|---|---|---|
| keyfile | dev (32) | 133/3/2 | 0,978 | 0,985 |
| keyfile | heldout (15) | 75/3/1 | 0,962 | 0,987 |
| tls | dev (12) | 66/1/0 | 0,985 | 1,000 |
| tls | heldout (6) | 48/0/0 | 1,000 | 1,000 |
| image | dev (14) | 37/2/0 | **0,949** | 1,000 |
| image | heldout (7) | 11/0/0 | 1,000 | 1,000 |

İmaj dev precision eşiğin altında. Üç kaynaktaki yanlışların çoğu PKCS#12: tarayıcı korpusun beklemediği `private-key UNRESOLVED` ve `PKCS12-KDF-SHA-256` raporluyor. TLS dev: RSA anahtar taşımalı sunucuda beklenmeyen `RSAES-PKCS1`. keyfile FN: JKS/JCEKS güven deposunda beklenen çözümlenmemiş malzeme.
