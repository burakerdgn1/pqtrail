# pqc-leitlinie-de

BMDS, BMI ve BSI ortak kılavuzu "Nationale Umsetzung der EU-Roadmap zur Umstellung auf Post-Quanten-Kryptografie – Gemeinsame Leitlinie von BMDS, BMI und BSI" için Rego kuralları. Paket `pqtrail.pqc_leitlinie_de`, çıktı `data.pqtrail.pqc_leitlinie_de.findings`, ref `pqc-leitlinie-de@2026-09-11.1`. Paket sürümündeki `2026-09-11` kılavuzun tarihi, `.1` paketin düzeltme sırasıdır; bulguların `source.version` alanı kılavuzun ve paketin ilk sürümünün tarihini (`2026-09-11`) taşır.

- Kaynak: `docs/sources/BSI-Leitlinie-Umstellung-PQC-2026-09-11-de.pdf`, 10 sayfa, Almanca. Kapak tarihi 11.09.2026, künyede "Stand August 2026" (s. 10). SHA-256 özeti `data.json` içindedir.
- Metnin niteliği: **tavsiye**. "strukturierte Empfehlungen" (2, s. 5); süreler "dringende Empfehlungen"dır, bağlayıcı olmaları için ayrıca karar gerekir (4.1, s. 6). Kurallar bir yükümlülük bildirmez.
- Atıflar bölüm numarası ve PDF'te basılı sayfa numarasıdır.
- BMDS, BMI ve BSI bu paketi incelemedi. Önem dereceleri pqtrail kararıdır; kılavuz derece vermez.
- Girdi ve bulgu biçimi `bafin-am-11-2026` ile aynıdır (docs/plan/F2.md).

## 2026-09-11 sürümüne göre değişiklik

Kurallar, mesajlar, atıflar, dereceler ve son tarihler aynıdır; değişen yalnız varlıkların sınıflandırılmasıdır. Dayanak CBOMkit PR #467 incelemesidir (23.12.2026, maddeler 2 ve 6). Yeniden üretim: `docs/upstream/cbomkit-pr467-repro.md`. Testler: `pr467_test.rego`.

- `classify.rego` içindeki ortak sınıflandırma bloğu `tr-02102-1@2026-01.2` ile aynıdır ("Rules of this block" satırından sonrası; `internal/export/cbomkit` içindeki `TestSharedClassification` denetler). Kuantum savunmasızlığı bloğu değişmedi.
- **PQ adı ve primitive:** İmza şeması `kem`/`key-agree`/`pke` ile, KEM `signature` ile gelirse alanlar çelişir; varlık PQ sayılmaz ve LEITLINIE-NOT-ASSESSED alır. Önceki sürümde bulgu almazdı, yani sessiz geçerdi.
- **PQ adı ve OID:** `cryptoProperties.oid` klasik, simetrik ya da başka bir PQ şemasının OID'i ise (ör. `ML-KEM-768` + `1.2.840.113549.1.1.1`) aynı sonuç. Aynı şemanın başka parametre kümesinin OID'i çelişki sayılmaz; bu paket parametre kümesini değerlendirmez. Bilinmeyen OID çelişki sayılmaz.
- **Hibritler:** İki parça aynı işe yaramalıdır (imza ya da anahtar kurma). `ECDSA+ML-KEM-768` (`kem`) ve `ECDH+ML-DSA-65` (`signature`) artık PQ sayılmaz; klasik okuma geçerlidir: LEITLINIE-MEDIUM-RISK (bağlama göre HIGH-RISK ya da NONE) ve LEITLINIE-NOT-ASSESSED. Yalın RSA, PKCS#1 v1.5 ve NIST/SEC/Brainpool eğrileri iki işe de uyar.
- **PQ ailesi ve ad:** `algorithmFamily` PQ iken ad simetrik bir şemayı ya da başka bir PQ şemasını söylüyorsa çelişki.
- **Eğriler:** `Edwards25519` = Curve25519, `Edwards448` = Curve448. Bu pakette sonuç değişmez.
- **Alan tipleri:** Sayı olarak yazılmış alanlar okunur, yanlış tipteki alanlar yok sayılır.
- Geçerli girdilerin sonucu aynıdır: `ML-KEM-768` (`kem`), `ML-DSA-65` (`signature`) ve `X25519+ML-KEM-768`, `X25519MLKEM768` gibi uyan hibritler bulgu almaz.

Eski sürüm `policy/pqc-leitlinie-de/` içinde değişmeden durur; onun kanıtı onunla yeniden üretilir.

## Kurallar

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| LEITLINIE-HIGH-RISK | kuantuma karşı savunmasız; kritiklik `critical`/`high` | high | 2030-12-31 | 3 | 5 |
| LEITLINIE-MEDIUM-RISK | kuantuma karşı savunmasız; kritiklik `normal` | medium | 2035-12-31 | 3 | 5 |
| LEITLINIE-NONE | kuantuma karşı savunmasız; kritiklik `none` | info | – | 3, Abbildung 2 | 5 |
| LEITLINIE-NOT-ASSESSED | kuantum savunmasızlığı değerlendirilemeyen varlık | medium (`none`: info) | – | pqtrail ölçüm sınırı | – |

- Kritiklikten risk sınıfına eşleme (`critical`/`high` → "hoch", `normal` → "mittel") pqtrail kararıdır; mesaj bunu söyler. Kılavuz üç etken sayar (saldırıya açıklık, beklenen zarar, geçiş süresi ve emeği; 4.5, s. 8), ölçüt vermez.
- Savunmasız: klasik asimetrik algoritmalar. Bilinen simetrik, hash, MAC, KDF, PQ ve hibrit varlıklar bulgu almaz.
- Değerlendirme tarihi son tarihten sonraysa derece `critical` olur; `info` yükselmez. Kılavuz, süre tutulamıyorsa bireysel riskin değerlendirilmesini ister (3, s. 5).
- `context` yoksa, boşsa, varlık listede yoksa ya da kritiklik bilinmiyorsa kritiklik `normal` sayılır (LEITLINIE-MEDIUM-RISK, 2035).
- Mosca, `organization.sector` ve `organization.protectionNeed` etkisizdir.
- LEITLINIE-NOT-ASSESSED kılavuzun bir ifadesi değildir; `source` alanı bu paketi gösterir. Sessiz kalmak "uygun" gibi okunacağı için vardır.
- PQ ve hibrit tespiti ile iç içe bileşenler `bafin-am-11-2026@2026-12-07.2` ve `tr-02102-1@2026-01.2` ile aynı kurallara uyar (ortak bloklar, `classify.rego`).

## `nis-cg-roadmap@2025-06` paketine göre

Bu paket yeni profilde (`de-finance@2027-01`) onun yerini alır. Koşullar, dereceler ve tarihler (2030, 2035) aynıdır; kaynak farklıdır:

- Eski paket NIS Cooperation Group yol haritasını BaFin AM 11/2026'daki tek cümlelik özetten aktarır. Bu paket Alman ulusal kılavuzunu doğrudan okur ve bölüm, sayfa verir.
- Kılavuz AB yol haritasının sürelerini devralır (2, s. 5). Yine de bulgular NIS CG metnine değil, yalnız kılavuza atıf yapar.
- Eski paket değişmeden durur; eski kanıtlar onunla yeniden üretilir.

Test: `opa test 'policy/pqc-leitlinie-de@2026-09-11.1'` ve `opa check --strict 'policy/pqc-leitlinie-de@2026-09-11.1'`. Paketin sürümleri aynı Rego paket adını kullanır, bu yüzden her klasör ayrı test edilir.
