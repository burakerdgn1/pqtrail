# ADR 0007: Günlük Tessera / C2SP tlog-tiles

- Durum: Kabul edildi (15.12.2026)

## Bağlam
İmzalı kanıtın sonradan sessizce silinmediği ya da değiştirilmediği gösterilebilmeli.

## Karar
Trillian Tessera, POSIX sürücüsüyle yerel dizinde. Tiles C2SP tlog-tiles; checkpoint C2SP signed-note (Ed25519 not imzası; F1'de not imzası Tessera'nın desteklediği Ed25519 ile, hibrit checkpoint F2'ye). `bundle.json` zarfları, dahil etme kanıtlarını ve checkpoint'i taşır; doğrulayıcı günlüğü çevrimdışı okur.

## Alternatifler
- Sigstore Rekor: sunucu ve ağ gerektirir; F1 yerel.
- Kendi Merkle ağacım: standart dışı, gereksiz risk.
- Git commit zinciri: dahil etme kanıtı standart değil.

## Sonuç
Tessera bağımlılığı (ve sürüm takibi) gelir. Checkpoint imzasının yalnız Ed25519 olması F1 için bilinen bir eksik, tehdit modelinde yazılı.
