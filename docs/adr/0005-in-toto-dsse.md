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
