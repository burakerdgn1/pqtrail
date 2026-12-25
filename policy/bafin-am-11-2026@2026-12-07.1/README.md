# bafin-am-11-2026

BaFin Aufsichtsmitteilung 11/2026 (BA), "IKT-Risiken in Finanzunternehmen beim Übergang zur Post-Quanten-Kryptografie" (07.12.2026) için Rego kuralları. Paket `pqtrail.bafin_am_11_2026`, çıktı `data.pqtrail.bafin_am_11_2026.findings`, ref `bafin-am-11-2026@2026-12-07.1`.

Paket sürümündeki `2026-12-07` AM'nin yayım tarihi, `.1` paketin düzeltme sırasıdır. Bulguların `source.version` alanı AM'nin kendi sürümünü (`2026-12-07`) taşır. BaFin bu paketi incelemedi.

## 2026-12-07 sürümüne göre değişiklik

- **Bütün varlıklarda Mosca (denetim bulgusu İ4-03):** `data.json` artık `"moscaAllAssets": true` taşır. Bu paketin yer aldığı bir değerlendirmede Go tarafı Mosca eşitsizliğini algoritmaların yanında sertifika, anahtar dosyası ve protokol varlıklarına da hesaplar; aynı bağlamda aynı algoritmanın algoritma, anahtar dosyası ve sertifika varlıkları aynı kuralı ve aynı son tarihi alır. Eski sürümde algoritma 2030, sertifika ve anahtar dosyası 2035 alabiliyordu. PRIORITY mesajı sürenin sertifikada ve anahtarda ne anlama geldiğini söyler.
- **BAFIN-AM-INVENTORY mesajı (İ4-02):** Mesaj artık yalnız o varlığı anlatır: değerlendirilemedi, envanterde açık nokta olarak işaretlenmeli (3.3 Abs. 2: "Kennzeichnung quantenanfälliger Verfahren und ungeklärter Sachverhalte"). Envanterin bütünü hakkında bir şey söylemez. Koşul, derece ve son tarih aynıdır.
- **Kaynak listesi (İ4-08):** `data.json` kaynak belgeyi, sürümünü ve SHA-256 özetini taşır.

Eski sürüm `policy/bafin-am-11-2026/` içinde değişmeden durur.

## Biçim

- Girdi: `{"bom": <CycloneDX 1.7 CBOM>, "evaluation_date": "YYYY-MM-DD", "context": {...} (isteğe bağlı, docs/plan/F2.md)}`
- Bulgu: `{rule_id, severity, deadline, message, asset_ref, criticality, source{document,version,section,page}, locations[{location,line}]}`
- Atıflar `docs/sources/BaFin-AM-11-2026.txt` metnindeki bölüm ve paragrafa ("Abs.") göredir; HTML metinde sayfa numarası yok, `page` boştur. Kaynakta iki bölüm "3.4" numarasını taşır, bu yüzden başlık da yazılır.
- Metnin niteliği: AM denetim **beklentisi** ("Die Bafin erwartet") bildirir. Süreler teknolojik gelişmeye bağlıdır ve öne çekilebilir (2, Abs. 3); beklentiler orantılılık ilkesine göre uygulanır (1.2, Abs. 2).

## Kural kataloğu

| Kural | Koşul | Derece | Son tarih | Kaynak | Metnin niteliği |
|---|---|---|---|---|---|
| BAFIN-AM-PRIORITY | kuantuma karşı savunmasız; kritiklik `critical`/`high` | high | 2030-12-31 | 3.4 (Priorisierung), Abs. 2 | beklenti |
| BAFIN-AM-PRIORITY | kuantuma karşı savunmasız; kritiklik `normal` ve `mosca.atRisk` | high | 2030-12-31 | 3.4 (Priorisierung), Abs. 2; 3.2, Abs. 2 | beklenti |
| BAFIN-AM-MIGRATION | kuantuma karşı savunmasız; kritiklik `normal`, Mosca riski yok | medium | 2035-12-31 | 3.4 (Priorisierung), Abs. 2 | beklenti |
| BAFIN-AM-NONE | kuantuma karşı savunmasız; kritiklik `none` | info | 2035-12-31 | 3.4 (Priorisierung), Abs. 2 | pqtrail kararı (AM test kodundan söz etmez) |
| BAFIN-AM-INVENTORY | kuantum savunmasızlığı değerlendirilemeyen her varlık (yalnız o varlık için; envanterin tamlığı ölçülmez): çözülemeyen, tanınmayan, adı ile alanları çelişen, sertifika, protokol, anahtar malzemesi | medium (`none`: info) | 2028-12-31 | 3.3, Abs. 2 | beklenti |
| BAFIN-AM-HYBRID | adının tamamı bilinen bir klasik + PQ birleşimi olan ve alanları buna uyan varlık | info | – | 3.6, Abs. 2 | beklenti: hibritin *incelenmesi*, kullanılması değil |

- Savunmasız: klasik asimetrik (RSA, (EC)DH, ECDSA, EdDSA, DSA, ECIES, ElGamal, MQV, X3DH, BLS ve eliptik eğri kullanan diğer asimetrikler). Bilinen simetrik, hash, MAC, KDF ve saf PQ varlıklar bulgu almaz; geri kalan her şey BAFIN-AM-INVENTORY alır.
- PQ sayılmak için ad bilinen bir PQ/hibrit adın tamamı ya da `algorithmFamily` PQ olmalı ve hiçbir alan (aile, eğri, primitive) buna karşı çıkmamalıdır. Çelişkide klasik okuma geçerlidir: varlık göç bulgusunu korur ve ayrıca BAFIN-AM-INVENTORY alır.
- Varlıklar `components[]` içinde her derinlikte ve `metadata.component` altında toplanır (`pedigree`, `metadata.tools`, `formulation` hariç).
- Değerlendirme tarihi son tarihten sonraysa derece `critical` olur. `info` bulguları yükselmez.
- Derece değerleri pqtrail kararıdır; AM derece vermez.
- BAFIN-AM-INVENTORY bulgusu çıkmaması envanterin tam olduğunu göstermez. 3.3'ün ölçülmeyen maddeleri `UNVERIFIED.md` içindedir.

## Bağlam

- `context` yoksa, boşsa, varlık listede yoksa ya da kritiklik bilinmiyorsa: kritiklik `normal`, Mosca yok. Savunmasız varlıklar BAFIN-AM-MIGRATION (2035) alır.
- **Varsayılan bağlam aynı sonucu vermez:** Go tarafı dosya verilmediğinde varsayılanları (5 yıl + 3 yıl, 2030) geçirirse 2026'da 5+3 > 4 olur ve `normal` varlıklar (bu sürümde sertifikalar da) BAFIN-AM-PRIORITY (2030) alır.
- `organization.sector` serbest metindir. `finance` dışındaki dolu değer mesaja kapsam notu (1.2) ekler; kuralı, dereceyi ve son tarihi değiştirmez.
- `organization.protectionNeed` ve `protection_need` etkisizdir: AM koruma ihtiyacını varlık düzeyinde ele alır ve eşik vermez.
- 2028-12-31'den sonraki değerlendirmelerde mesaja AM'nin geçerlilik süresinin dolduğu notu eklenir (1.3).

## Kurumsal kilometre taşları

`data.pqtrail.bafin_am_11_2026.milestones` varlığa bağlı değildir ve bulgu üretmez. Yol haritasını F2-3 üretir; bu liste atıflı başvuru içindir.

| Tarih | Beklenti | Kaynak |
|---|---|---|
| 2027-06-30 | Leitungsorgan onaylı ilk yol haritası | 3.1, Abs. 2 |
| 2027-12-31 | Yönetişim (yönetim organı, strateji, roller, koordinasyon) | 3.1, Abs. 2 |
| 2028-12-31 | Eksiksiz kriptografik envanter | 3.3, Abs. 2 |
| 2028-12-31 | Kritik/önemli işlevleri destekleyen IKT üçüncü taraflarından göç planı bilgileri ve sözleşme güvencesi | 3.7, Abs. 2 |
| 2029-12-31 | Kuantum risklerinin eksiksiz değerlendirmesi | 3.2, Abs. 2 |
| 2029-12-31 | Ayrıntılı göç planı | 3.4 (Migrationsplanung und Kontinuität), Abs. 2 |
| 2030-12-31 | Özellikle kritik sistemler ve uzun süre korunması gereken veriler göç etmiş | 3.4 (Priorisierung), Abs. 2 |
| 2035-12-31 | Kalan tüm sistemler göç etmiş | 3.4 (Priorisierung), Abs. 2 |

Test: `opa test 'policy/bafin-am-11-2026@2026-12-07.1'` ve `opa check --strict 'policy/bafin-am-11-2026@2026-12-07.1'`. Paketin iki sürümü aynı Rego paket adını kullanır, bu yüzden her klasör ayrı test edilir.

## Sertifikalar

`BAFIN-AM-CERT-SIGNATURE-RISK` (info, son tarih yok, Ziff. 3.2 Abs. 2): kuantuma açık imzalı sertifika. Protokol ve anahtar varlıkları için ayrı kural yoktur; mevcut öncelik, geçiş ve envanter kuralları uygulanır.
