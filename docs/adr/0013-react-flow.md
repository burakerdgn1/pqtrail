# ADR 0013: Bağımlılık grafiği için React Flow

Durum: kabul. Tarih: 19.12.2026. Kaynak: `docs/plan/F5-brief.md` teknik çerçeve.

## Karar

F5-1 bağımlılık grafiği `@xyflow/react` 13.1.0 kullanır. Düğümler CBOM `dependencies` kenarlarından gelir: dosya veya servis → kripto varlık. Büyük grafta görünür pencere ve ada göre küme kullanılır.

## Gerekçe

Brif React Flow'u varsayılan olarak adlandırır. Paket `registry.npmjs.org` üzerindedir, sürüm sabittir, `--ignore-scripts` ile kurulur. Kendi yerleşim kodu yazmak F5-1 süresini grafiğe değil yerleşime harcar.

## Reddedilen

- Elle SVG yerleşimi. Küçük demo için yeter; kaydırma, seçim ve klavye odağı yeniden yazılır.
- Harici grafik CDN'i. CSP ve R2 dışına çıkar.
