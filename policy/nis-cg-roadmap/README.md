# nis-cg-roadmap

NIS Cooperation Group "Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography" (2025-06) için Rego kuralları. Paket `pqtrail.nis_cg_roadmap`, çıktı `data.pqtrail.nis_cg_roadmap.findings`, ref `nis-cg-roadmap@2025-06`.

> **İkincil atıf.** Birincil AB metni elimizde yok. Kurallar yalnız BaFin AM 11/2026, Bölüm 2 Abs. 2'deki tek cümlelik özete dayanır. Her bulgunun `source` alanı ve mesajı bunu belirtir. Ayrıntı: `UNVERIFIED.md`.

Özet cümle: "Die EU-Roadmap der NIS-Kooperationsgruppe empfiehlt die Umstellung von Hochrisiko-Anwendungsfällen bis Ende 2030 und von Anwendungsfällen mit mittlerem Risiko bis Ende 2035 sowie die weitestmögliche Migration anderer Systeme."

- Metnin niteliği: **tavsiye** ("empfiehlt"). BaFin'e göre yol haritası risk odaklı bir planlama aracıdır ve her finans kurumu için doğrudan geçerli yasal süre koymaz.
- Girdi ve bulgu biçimi `bafin-am-11-2026` ile aynıdır (docs/plan/F2.md).

| Kural | Koşul | Derece | Son tarih | Kaynak |
|---|---|---|---|---|
| NIS-CG-HIGH-RISK | kuantuma karşı savunmasız; kritiklik `critical`/`high` | high | 2030-12-31 | BaFin AM 11/2026 §2, Abs. 2 üzerinden |
| NIS-CG-MEDIUM-RISK | kuantuma karşı savunmasız; kritiklik `normal` | medium | 2035-12-31 | aynı |
| NIS-CG-NONE | kuantuma karşı savunmasız; kritiklik `none` | info | – | aynı |
| NIS-CG-NOT-ASSESSED | kuantum savunmasızlığı değerlendirilemeyen varlık | medium (`none`: info) | – | pqtrail ölçüm sınırı |

- Savunmasız: klasik asimetrik algoritmalar. Bilinen simetrik, hash, MAC, KDF, PQ ve hibrit varlıklar bulgu almaz.
- Değerlendirme tarihi son tarihten sonraysa derece `critical` olur; `info` yükselmez.
- `context` yoksa, boşsa, varlık listede yoksa ya da kritiklik bilinmiyorsa kritiklik `normal` sayılır (NIS-CG-MEDIUM-RISK, 2035).
- Mosca, `organization.sector` ve `organization.protectionNeed` etkisizdir; özette karşılıkları yok.
- **Değerlendirilemeyen varlıklar:** Özette envanterle ilgili bir ifade yok. Yine de sessiz kalmak "uygun" gibi okunacağı için çözülemeyen, tanınmayan, adı ile alanları çelişen varlıklar ile sertifika, protokol ve anahtar malzemesi NIS-CG-NOT-ASSESSED alır. Bu bulgunun kaynağı yol haritası değil, pqtrail'in ölçüm sınırıdır.
- PQ ve hibrit tespiti ile iç içe bileşenler `bafin-am-11-2026` ile aynı kurallara uyar (ortak blok, `classify.rego`).
- Önem dereceleri pqtrail kararıdır.

Test: `opa test policy/nis-cg-roadmap` ve `opa check --strict policy/`.
