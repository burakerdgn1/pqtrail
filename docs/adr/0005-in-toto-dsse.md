# ADR 0005: Kanıt formatı in-toto Statement v1 + DSSE

- Durum: Kabul edildi (15.12.2026)

## Bağlam
Envanter, değerlendirme ve raporun kim tarafından, hangi girdiden üretildiği çevrimdışı doğrulanabilmeli.

## Karar
Her adım bir in-toto Statement v1 (`_type: https://in-toto.io/Statement/v1`, `subject`, `predicateType`, `predicate`). F1'de üç predicate: `cbom`, `evaluation`, `report` (`https://pqtrail.dev/<ad>/v0.1` tipleri, yerel tanım). İfade DSSE zarfına konur; PAE üzerinden imzalanır; zarfta birden fazla imza ve `keyid` bulunur.

## Alternatifler
- JWS/COSE: tek imza odaklı; çoklu imza ve tedarik zinciri araçlarıyla uyum zayıf.
- Özel format: doğrulayıcı ekosistemi yok.

## Sonuç
Standart DSSE doğrulayıcıları imzaları okuyabilir, ama ML-DSA-65 imzasını tanımayabilir; tam doğrulama `pqtrail verify` ile yapılır.

## Sürüm notu: paket v0.3 (24.12.2026)

`pqtrail-bundle/v0.3` karar kayıtlarını ve ham güven zincirini taşır. 24.12.2026'dan beri isteğe bağlı `entry_checkpoints` alanı da vardır: tüketimi içeren, tanık imzalı eski bir checkpoint; tüketim anını (T_c, ADR 0010) kanıtlar. Alan yalnız v0.3 ve v0.4 pakette bulunabilir; bu alan için sürüm numarası değişmedi.

Bu alanı tanımayan eski doğrulayıcı, alanı taşıyan paketi bilinmeyen alan diye reddeder. Bu bilinçlidir: alanı atlayan bir doğrulayıcı, tüketimi paketin zamanıyla yargılar ve kanıtın bir bölümünü denetlemeden "geçti" diyebilirdi. Alanı taşımayan v0.3 paketler bu değişiklikten etkilenmez.

## Sürüm notu: paket v0.4 ve kullanım kimliği (25.12.2026, Burak'ın kararı)

Tüketim ifadesi (`pqtrail-consumption/v0.2`) zorunlu bir `useID` taşır: sunucunun tüketimi imzalarken ürettiği rastgele 128 bit, 32 küçük harfli onaltılık karakter. Eski ifade (`pqtrail-consumption/v0.1`) bu alanı taşımaz; alanın boş yazılması da bozuk sayılır. `predicateType` değişmedi: günlüğü tarayan eski bir doğrulayıcı yeni kaydı da tüketim olarak görür ve sayar.

Pakette en az bir tüketim `useID` taşıyorsa sürüm `pqtrail-bundle/v0.4`, yoksa `pqtrail-bundle/v0.3`'tür. Alanları v0.3 ile aynıdır. Sürüm içeriğe uymuyorsa paket reddedilir. v0.4'ü bilmeyen doğrulayıcı (v0.8.0 dahil) paketi sürümünden reddeder; tüketim taşımayan paketler v0.3 kaldığı için onlarda okunur.

Doğrulama kuralı:

| Aynı talebin kayıtları | Sonuç |
|---|---|
| aynı `useID`, aynı yük | tek kullanım; kayıt sayısı not edilir |
| farklı `useID`, ya da biri kimliksiz | `multiple consumptions`, karar düşer |
| aynı `useID`, farklı yük ya da başka talep | `multiple consumptions`, karar düşer |
| hepsi kimliksiz, aynı yük | eskisi gibi geçer; `legacy consumption without useID` uyarısı |

Kimlik günlük sahibinin sunucusundan gelir; hile yapan bir günlük sahibine karşı kanıt değildir (`docs/threat-model.md`).
