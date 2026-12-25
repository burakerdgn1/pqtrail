# pqc-leitlinie-de

BMDS, BMI ve BSI ortak kılavuzu "Nationale Umsetzung der EU-Roadmap zur Umstellung auf Post-Quanten-Kryptografie – Gemeinsame Leitlinie von BMDS, BMI und BSI" için Rego kuralları. Paket `pqtrail.pqc_leitlinie_de`, çıktı `data.pqtrail.pqc_leitlinie_de.findings`, ref `pqc-leitlinie-de@2026-09-11`.

- Kaynak: `docs/sources/BSI-Leitlinie-Umstellung-PQC-2026-09-11-de.pdf`, 10 sayfa, Almanca. Kapak tarihi 11.09.2026, künyede "Stand August 2026" (s. 10). SHA-256 özeti `data.json` içindedir.
- Metnin niteliği: **tavsiye**. "strukturierte Empfehlungen" (2, s. 5); süreler "dringende Empfehlungen"dır, bağlayıcı olmaları için ayrıca karar gerekir (4.1, s. 6). Kurallar bir yükümlülük bildirmez.
- Atıflar bölüm numarası ve PDF'te basılı sayfa numarasıdır.
- BMDS, BMI ve BSI bu paketi incelemedi. Önem dereceleri pqtrail kararıdır; kılavuz derece vermez.
- Girdi ve bulgu biçimi `bafin-am-11-2026` ile aynıdır (docs/plan/F2.md).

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
- PQ ve hibrit tespiti ile iç içe bileşenler `bafin-am-11-2026` ile aynı kurallara uyar (ortak bloklar, `classify.rego`).

## `nis-cg-roadmap@2025-06` paketine göre

Bu paket yeni profilde (`de-finance@2027-01`) onun yerini alır. Koşullar, dereceler ve tarihler (2030, 2035) aynıdır; kaynak farklıdır:

- Eski paket NIS Cooperation Group yol haritasını BaFin AM 11/2026'daki tek cümlelik özetten aktarır. Bu paket Alman ulusal kılavuzunu doğrudan okur ve bölüm, sayfa verir.
- Kılavuz AB yol haritasının sürelerini devralır (2, s. 5). Yine de bulgular NIS CG metnine değil, yalnız kılavuza atıf yapar.
- Eski paket değişmeden durur; eski kanıtlar onunla yeniden üretilir.

Test: `opa test policy/pqc-leitlinie-de` ve `opa check --strict policy/pqc-leitlinie-de`.
