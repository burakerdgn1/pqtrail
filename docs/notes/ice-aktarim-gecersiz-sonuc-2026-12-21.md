# Geçersiz içe aktarma sonucu

Tarih: 21.12.2026. Dal `f7`. Üretim dosyaları `importer.go`, `convert.go` ve `names.go` değişmedi. Sınırlar değişmedi. Test kancası eklenmedi.

`Parse` ile kurulabilen girdi: iki araç bileşeni, ikisi de `type` `application` ve `name` `t`. Ayrıldıkları üye `licenses`; biri `name` `a`, öteki `name` `b`. Bu üye içe aktarılmaz. Kalan iki bileşen aynıdır. `metadata.tools.components` şemada `uniqueItems` taşır. Sonuç şemayı tutmaz.

`importer_test.go` içindeki `TestDroppedToolMembersMakeTheResultInvalid` bu girdiyi verir. Hata `importer: result is not valid` içerir. BOM ve rapor dönmez.
