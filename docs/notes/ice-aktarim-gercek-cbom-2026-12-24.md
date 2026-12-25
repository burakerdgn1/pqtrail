# Gerçek dış CBOM içe aktarma (24.12.2026)

pqtrail'in kendisinin yazmadığı, gerçek bir araçtan çıkan CBOM ilk kez içe aktarıldı. Bu bir içe aktarma denemesidir, tarayıcı ölçümü değildir: algoritmaları cdxgen buldu, pqtrail yalnız okudu, değerlendirdi ve imzaladı. `docs/notes/ice-aktarim-gercek-cbom-2026-12-22.md` böyle bir dosya bulunmadığını yazıyordu.

**Sonuç: biçim, imza ve yeniden değerlendirme zinciri çalıştı. İstenen paketin CBOM'unda ise hiç bileşen yok; bu yüzden bileşen aktarımı yalnız ek denemede sınandı.**

## Kaynak

- Paket: `@simplewebauthn/server` 14.2.1 (korpusta yok, yedek listesinden). İndirme kaydı: `indirmeler.md`.
- Araç: `@cyclonedx/cdxgen` 12.9.3, karşılaştırmadaki seçeneklerle (`--include-crypto --evidence --no-install-deps`), ağ `sandbox-exec` ile kapalı. Çıkış kodu 0.
- CBOM: CycloneDX 1.7, SHA-256 `b672e06fa6fbc8e3867a9b41f0c1a73ad6347df470ed09e01d23bcc07c4e26a5`.
- pqtrail: f7 commit `634a1fd`, `pqtrail scan --import <cbom> --profile de-finance@2027-01`, sonra `pqtrail verify --reevaluate`. İlk koşunun programı, belgelerde kaydedilmemiş değişiklik varken derlendi. Koşu `634a1fd`'nin temiz kopyasından derlenen programla yinelendi: CBOM ve değerlendirme bayt bayt aynı, `scan` ve `verify` yine 0 ile çıktı.

## Sonuçlar

| | İstenen deneme: `@simplewebauthn/server` | Ek deneme: karşılaştırmadaki 31 cdxgen çıktısı birlikte |
|---|---|---|
| CBOM'daki bileşen | 0 | 26 (hepsi algoritma, 43 konum) |
| Alınan | 0 | 26; birleşince 6 varlık, 43 konum |
| Düşürülen bileşen | 0 | 0 |
| Düşürülen üye | 6 | 212 |
| Değiştirilen / yeniden adlandırılan / tanınmayan | 1 / 0 / 0 | 65 / 15 / 9 |
| Bulgu (critical / high / medium / low / info) | 0 / 0 / 0 / 0 / 0 | 2 / 1 / 3 / 2 / 2 |
| `verify --reevaluate` | geçti (çıkış 0) | geçti (çıkış 0) |

Düşürülen üyeler ve nedenleri: her CBOM'da `annotations`, `metadata/authors`, `metadata/lifecycles`, `metadata/tools/components/0/authors`, `serialNumber` ve `services`; ek denemede bunlara 26 bileşenin `evidence/identity` alanı eklenir. İçe aktarıcı bu alanları almaz ve her birini CBOM'a `pqtrail:import.dropped.path` olarak yazar. `evidence/identity` algoritma adını ve konumu yineler; ikisi de bileşenin adında ve `occurrences` alanında kalır (43 konumun 43'ü alındı). Ötekiler algoritma ya da konum taşımaz.

## Görülenler

- İstenen paket kriptografi kullanır (WebCrypto çağrıları kaynakta metin aramasıyla görülür), ama cdxgen'in çıktısında kriptografik bileşen yoktur. "0 bulgu" bu yüzden paketin temiz olduğu anlamına gelmez; pqtrail'in çıktısı bunu ayrıca söylemez.
- cdxgen 12.9.3, SHA-1 için pqtrail'in tanımadığı bir OID yazar (`2.16.840.1.113719.1.2.8.82`). İçe aktarıcı adı bu yüzden standart yazıma çevirmez ve OID'yi tanınmayan diye kaydeder; politika SHA-1'i yine `critical` olarak bulur.
- cdxgen HMAC'i özetin adıyla yazar ve türünü yalnız kendi özelliğinde (`cdx:crypto:primitive`) taşır. İçe aktarıcı bu özelliği yorumlamaz; böyle bir HMAC pqtrail'de özet fonksiyonu olarak değerlendirilir.

Kod değişmedi. Son iki nokta için bir kural yazılıp yazılmayacağı `insan-gerekli.md`'dedir. CBOM'lar, değerlendirmeler ve `verify` çıktıları korpus deposundadır: `runs/2026-12-24/import/`.
