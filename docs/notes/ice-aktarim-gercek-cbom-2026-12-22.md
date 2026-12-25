# Gerçek CBOM içe aktarma

Tarih: 22.12.2026. Dal `f7`. İçe aktarıcı, tarayıcı ve politika değişmedi. Yeni sentetik CBOM yazılmadı. İndirme, imaj çalıştırma ve cdxgen kurulumu yok.

## Aranan kaynak

Hazır CBOM: `metadata.tools` adı `cbomkit` veya `cdxgen` olan, bu araçların yazdığı dosya.

Repoda bu ada uyan hazır dosya yok. `cdxgen` dizesi yalnız `docs/PLAN.md` ve `docs/adr/0003-cyclonedx-1-7.md` içinde geçer. `docs/sources/cbomkit-2.5.0` örnek CBOM taşımaz.

Sayılmayan ve bu oturumda kullanılmayan dosyalar:

- `internal/policy/testdata/small.cbom.json`. `metadata.tools.components` adı `pqtrail-scanner-jsts`.
- `internal/importer/testdata/cbomkit-style.cdx16.json`. `metadata.tools.services` adı `CBOMkit`. Elle yazılmış biçim örneği.
- Corpus `expected.cbom.json` dosyaları.
- `pqtrail scan` çıktıları. `demo/` altındaki CBOM'lar bu kümededir.

## 19.12.2026 yerel koşu kaydı

Kayıt `docs/upstream/cbomkit-2.5.0-local-run.md`. Gösterdiği örnek yol `internal/policy/testdata/small.cbom.json`. Bu dosya yukarıdaki listede sayılmaz. Aracı `pqtrail-scanner-jsts`.

Zayıflık CBOM için kayıt algoritma listesi verir: MD5, RSASSA-PKCS1-SHA-1, AES-128-ECB, DES-EDE3-CBC, RC4, RSA-2048, SHA-256. Dosya yolu yoktur.

## Sonuç

| Alan | Değer |
|---|---|
| Dosya | yok |
| Araç | yok |
| İçe aktarma | olmadı; `scan --import` çalıştırılmadı |
| Politika bulgusu | yok; politika çalıştırılmadı |
| Verify | geçmedi; `verify` çalıştırılmadı |

Başarısız adım kaynak dosyanın bulunmasıdır. Komut hata metni yoktur.

Dondurulmuş dış ölçüm 0,933 / 0,833 durur.
