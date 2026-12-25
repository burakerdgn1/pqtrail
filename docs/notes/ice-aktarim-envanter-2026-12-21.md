# İçe aktarılan CBOM envanteri

Tarih: 21.12.2026. Dal `f7`. Okunan dosyalar: `internal/importer/importer.go`, `convert.go`, `names.go`, `importer_test.go`. Kod değişmedi. Yeni özellik yok.

## Parse sınırları

Sınırı aşan belge bütün olarak reddedilir. Hata `ErrLimit` sarar.

| Sınır | Değer | Ne sayılır |
|---|---|---|
| `MaxBytes` | `32 << 20` | belgenin bayt uzunluğu |
| `MaxDepth` | 64 | dize dışındaki iç içe `[` ve `{` |
| `MaxValues` | `3_000_000` | dize dışındaki `[`, `{` ve `,` |
| `MaxString` | `1 << 20` | bir dizenin bayt uzunluğu; `\` sonraki baytı atlar |
| `MaxComponents` | `100_000` | kök, üst düzey ve iç içe bileşenler |

`checkSize` JSON olduğunu söylemez. Ad tanıma sınırı `maxNameLen` 64'tür; belgeyi reddetmez. `maxSample` 50, özete yazılan tanınmayan ve düşürülen yol sayısıdır; belgeyi reddetmez.

## Reddedilen girdiler

`Parse` hata verirse BOM ve rapor ikisi de yoktur. Red:

- sınır aşımı (`ErrLimit`)
- katı JSON değil: yinelenen üye, geçersiz UTF-8, artan veri (`jcs.ErrInvalid`)
- JSON nesnesi değil ya da `bomFormat` `CycloneDX` değil
- `specVersion` `1.6` ya da `1.7` değil
- CycloneDX 1.7 şeması tutmuyor; 1.6 da aynı şemayla bakılır
- şemadan sonra `cbom.Parse` hata verirse
- `convert`: bileşen sınırı, iç içe `components` çözümü, `RewriteCryptoRefs`, metadata `properties` ya da `tools` çözümü, `cbom.Merge`, `cbom.Marshal`, sonucun şeması

1.6 belgesi 1.7'ye yükseltilir; bu red değil, değişiklik notudur. Tanınmayan algoritma belgeyi reddetmez.

## Adların kanonikleşmesi

`parseName` adı büyütür, `_` yerine `-` koyar. 64 bayttan uzun ad eşleşmez. JWA adları (`HS256`, `RS256`, `ES256` ve dosyadaki kardeşleri) doğrudan olguya gider. Diğer adlar `nameRules` ile bit, mod, özet ve eğriye ayrılır. Özet `canonHash` ile `MD5`, `SHA-…` ya da `SHA3-…` olur. Eğri `canonCurve` ile küçük harfe iner, `nist`/`secg`/`x962`/`brainpool`/`other` öneki atılır, `-` ve `_` silinir, sonra `curveAlias` kanonik kimliği verir. SLH-DSA parametresinin son harfi küçültülür.

`canonicalAlgorithm` bu olguları OID, `algorithmProperties` ve `render` ile birleştirir. Çelişki yoksa ad kanonik ada çekilir. Eski ad `pqtrail:import.name` olur. `pqtrail:resolution` değeri `resolved` olur. Kanonik biçimde yeri olmayan değer `pqtrail:import.` altında kalır.

## Tanınmayan ad

Kanonik ad kesin değilse ad olduğu gibi kalır. Neden `pqtrail:import.unrecognized` değerine yazılır. `pqtrail:resolution` yazılmaz. Belge durur. Aynı kayıt, `cryptoProperties` olmayan kriptografik varlıkta `no cryptoProperties` ve TLS adı `UNRESOLVED` iken `protocol setting not determined` için de açılır.

## Yabancı pqtrail özelliği

Özellik adı, boşlukları atılıp küçültülünce `pqtrail` ile başlıyorsa pqtrail'e ayrılmıştır. Adın önüne `foreign:` gelir; örnek `pqtrail:resolution` → `foreign:pqtrail:resolution`. Büyük harf ve baştaki boşluk da aynı kurala girer. `additionalContext` içindeki her `pqtrail:` (büyük-küçük harf duyarsız) aynı öneki alır; önünde zaten `foreign:` varsa ikinci kez eklenmez. İçe aktarıcı kendi `pqtrail:source` değerini `import` yazar. Yabancı değer bu adı taşımaz.

## Testlerin kapsadığı red yolları

`TestParseRejects` şu adlarla bütün belgeyi reddeder: `empty`, `not an object`, `not json`, `spdx`, `1.5`, `duplicate member`, `duplicate nested`, `trailing data`, `invalid utf-8`, `schema`, `unknown member`, `null component`, `huge line`, `too deep`, `deep brackets`, `many values`, `long string`, `too large`, `many components`. `duplicate member`, `duplicate nested`, `trailing data` ve `invalid utf-8` `jcs.ErrInvalid` bekler. Sınır aşanlar `ErrLimit` bekler. Diğerleri yalnız hata bekler.

## Kapsanmayan red yolu

`result is not valid`. `convert`, ürettiği belgeyi `cbom.Validate` ile yeniden bakar ve hata metnini `importer: result is not valid` diye sarar. `importer_test.go` bu metni bekleyen bir girdi taşımaz.
