# ADR 0003: CBOM formatı CycloneDX 1.7

- Durum: Kabul edildi (15.12.2026)

## Bağlam
Envanterin başka araçlarla (CBOMkit, cdxgen, Dependency-Track) değiş tokuş edilebilmesi ve imzalanabilir, tekrarlanabilir bir hash'inin olması gerekir.

## Karar
CycloneDX 1.7 (`cryptographic-asset` bileşenleri, `cryptoProperties.algorithmProperties`, `evidence.occurrences`, `dependencies`). Her çıktı resmi JSON şemasına karşı doğrulanır; şema dosyası sürümü ve SHA-256'sı ile repoya konur. `bom-ref` içerikten türetilir (kararlı). Hash'ler RFC 8785 JCS kanonik serileştirmesi üzerinden alınır.

## Alternatifler
- CycloneDX 1.6: CBOM'u ilk getiren sürüm; 1.7 geriye uyumlu ve daha yeni alanlar içeriyor.
- SPDX 3.0: kripto varlık modeli CBOM kadar ayrıntılı değil.
- Özel format: birlikte çalışabilirlik yok.

## Sonuç
Şemaya bağlıyız; 1.7 dışı alanlar `properties` ile `pqtrail:` önekinde taşınır.
