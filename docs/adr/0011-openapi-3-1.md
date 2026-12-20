# ADR 0011: OpenAPI 3.1 ve oapi-codegen

Durum: kabul. Tarih: 18.12.2026. F4 planı §4'teki araç riskini kapatır.

## Deneme

18.12.2026'da `github.com/oapi-codegen/oapi-codegen/v2` v2.9.0, geçici bir OpenAPI 3.1.0 belgesinden `std-http-server` ve modeller üretti. Belge `jsonSchemaDialect` olarak JSON Schema 2020-12 kullanıyordu. `type: [string, "null"]` üretilen kodda `*string` oldu. `oneOf` artı `const` ile yazılmış bir alan `any` birliğine düştü. Üretim `net/http` arayüzü verdi; chi veya başka bir yönlendirici gerekmedi. Araç Go 1.26 ister; depo Go 1.27 kullanır.

## Karar

1. Sözleşme `api/openapi.yaml` içinde OpenAPI 3.1 kalır.
2. Modeller ve sunucu arayüzü oapi-codegen v2.9.0 ile üretilir (`std-http-server`, paket `httpapi`). Üretilen dosya depoya girer. `make check` aynı aracı yeniden çalıştırır; fark varsa düşer.
3. Enum alanları `type: string` ve `enum` ile yazılır. `oneOf` ve `const` kullanılmaz.
4. İsteğe bağlı boş alan `type: [T, "null"]` ile yazılır.

## Reddedilen

- Sözleşmeyi OpenAPI 3.0'a indirmek. Plan 3.1 ister; denenen üretim bu sözleşmenin nesne, yol ve sorun gövdesi için yeterliydi.
- Handler'ları ve tipleri elle yazmak. Plan bunu üretimin yetmediği duruma saklıyordu.
- `oneOf` + `const` enum'ları. Üretilen tip `any` olur ve derleyici değeri tutmaz.
