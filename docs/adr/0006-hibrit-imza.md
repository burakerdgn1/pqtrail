# ADR 0006: Ed25519 + ML-DSA-65 hibrit imza (ikisi de zorunlu)

- Durum: Kabul edildi (15.12.2026)

## Bağlam
Kanıtlar on yıllarca geçerli kalmalı; ML-DSA henüz yeni, Ed25519 kuantuma dayanıksız. BSI hibrit kullanımı önerir.

## Karar
Her DSSE zarfı iki ayrı imza taşır: Ed25519 ve ML-DSA-65 (`crypto/mldsa`). Doğrulayıcı ikisini de şart koşar (AND); biri eksik ya da geçersizse doğrulama başarısız olur. Anahtar kimliği = açık anahtarın SHA-256'sının ilk 16 baytı, algoritma önekiyle (`ed25519:…`, `mldsa65:…`). Algoritma seti konfigürasyonla değiştirilebilir (IETF composite ML-DSA'ya geçiş, A4). Bu cümlenin yerine aşağıdaki not geçer.

**Not (23.12.2026):** Algoritma seti sabit: Ed25519 + ML-DSA-65. Değişiklik yeni biçim sürümüdür. ML-DSA-87'ye geçiş bu döngüde yapılmaz.

## Alternatifler
- Yalnız ML-DSA: uygulama hatalarına karşı klasik güvence yok.
- Composite ML-DSA (tek imza): IETF taslağı henüz kesinleşmedi.
- OR mantığı: zayıf olan imza güvenliği belirler; reddedildi.

## Sonuç
Zarf boyutu ~3,4 KB büyür (ML-DSA-65 imzası 3309 bayt). Kabul edilebilir.
