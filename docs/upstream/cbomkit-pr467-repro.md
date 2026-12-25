# CBOMkit PR #467: inceleme maddelerinin yeniden üretimi

Tarih: 25.12.2026. İnceleme: 23.12.2026, `n1ckl0sk0rtge`, `CHANGES_REQUESTED`, https://github.com/cbomkit/cbomkit/pull/467. İnceleme metni yapay zekâ ile üretildiğini ve hata içerebileceğini yazar; bu yüzden her madde düzeltmeden önce çalıştırıldı.

## Yöntem

- Sınanan durum: CBOMkit fork'u, commit `fcb5ff5` (`tr-02102-1@2026-01`, tarih 2026-12-19).
- Girdi biçimi `OPAComplianceService.wrapInput` ile aynıdır: OPA `{"input": <CBOM>}` alır, yani Rego'da `input` CBOM'un kendisidir. CBOM CycloneDX 1.6'dır.
- İlk yol: `opa eval -d opa/ -i <girdi> 'data.policies.tr_02102_1.findings'` (OPA 1.23.2).
- İkinci yol: resmi CBOMkit 2.5.0 arka uç imajı (`sha256:a1808958…`), `POST /api/v1/compliance/check?policyIdentifier=tr_02102_1`. Konteynerler dışarıya kapalı bir Docker ağındaydı.
- İkinci yolun sınırı: OPA sunucu imajı yerelde yoktu. Onun yerine OPA'nın Go kütüphanesini (v1.23.2) kullanan, yalnız `/health` ve `/v1/data/policies/<ad>` uçlarını yanıtlayan küçük bir sunucu koştu. `2.x` dalından derlenmiş bir arka uç denenmedi.
- "Genel durum", CBOMkit yanıtındaki `globalComplianceStatus` değeridir. `unknown` ya da `quantum-vulnerable` bulgu onu `false` yapar.

İki yol her girdide aynı sonucu verdi.

## Maddeler

| # | Girdi | Beklenen | `fcb5ff5` sonucu | Genel durum | Karar |
|---|---|---|---|---|---|
| 1 | TLS protokolü, `bom-ref` yok | `unknown` | `unknown` | false | karşılaştırma |
| 1 | aynı TLS + `ML-KEM-768` (`kem`), ikisinde de `bom-ref` yok | TLS `unknown`, KEM `quantum-safe` | ikisi de `quantum-safe` | **true** | doğrulandı |
| 2 | `ML-KEM-768`, `kem`, OID `1.2.840.113549.1.1.1` (RSA) | çelişki, `unknown` | `quantum-safe` | **true** | doğrulandı |
| 2 | `ML-KEM-768`, `signature` | çelişki, `unknown` | `quantum-safe` | **true** | doğrulandı |
| 2 | `ML-DSA-65`, `kem` | çelişki, `unknown` | `quantum-safe` | **true** | doğrulandı |
| 3 | `ML-KEM-512`, parametre `768` | çelişki | CONFLICT, `unknown` | false | karşılaştırma |
| 3 | `ML_KEM_512`, parametre `768` | çelişki | `quantum-safe` | **true** | doğrulandı |
| 3 | `FrodoKEM-1976-AES` | 976 sayılmaz | `quantum-safe` | **true** | doğrulandı |
| 3 | `SLH-DSA-SHA2-128`, parametre `192` | çelişki | `quantum-safe` | **true** | doğrulandı |
| 4 | `SHA-256`, primitive yok | `na` | `unknown` | false | doğrulandı |
| 4 | `SHA-256`, primitive `unknown` | `na` | `unknown` | false | doğrulandı |
| 4 | `SHA-256`, primitive `hash` | `na` | `na` | true | karşılaştırma |
| 5 | `Ed25519`, `curve: Edwards25519` | `curve: Ed25519` ile aynı | ayrıca CONFLICT ve EC-CURVE-UNKNOWN | false | doğrulandı |
| 5 | `Ed448`, `curve: Edwards448` | aynı | ayrıca CONFLICT ve EC-CURVE-UNKNOWN | false | doğrulandı |
| 6 | `ECDSA+ML-KEM-768` (`kem`) | çelişki, HYBRID yok | HYBRID, `quantum-safe` | **true** | doğrulandı |
| 6 | `ECDH+ML-DSA-65` (`signature`) | çelişki, HYBRID yok | HYBRID, `quantum-safe` | **true** | doğrulandı |
| 7 | `RSA-3072+ML-KEM-1024` (`kem`) | `+ML-KEM-768` ile aynı | CONFLICT, RSA-KEYLEN, `unknown` | false | doğrulandı |
| 8 | `HMAC-SHA2-256-96` (`mac`) | MAC-TAGLEN, HMAC-TRUNCATION | yalnız MAC (`info`), `na` | **true** | doğrulandı |
| 9 | `AES-64-GCM`, parametre `256` | öneri yok | AES (`info`), `na` | **true** | doğrulandı |
| 9 | `AES-256-GCM`, parametre `256`, `pqtrail:keySize=128` | öneri yok | AES (`info`), `na` | **true** | doğrulandı |
| 10 | paketin yanında README | var | yok | – | doğrulandı |
| 11 | `ConcatenationKDF` (`kdf`) | `unknown` | NOT-COVERED (`low`), `quantum-vulnerable` | false | doğrulandı |
| 12 | Keycloak örneği, süre | tek değerlendirme | bulgular iki kez hesaplanır | – | doğrulandı (kod okuması; süre aşağıda) |
| G1 | `opa test opa/` | iki politika | 19 test, hepsi `quantum_safe` | – | doğrulandı |
| G2 | `fcb5ff5` mesajı | `Signed-off-by` | yok | – | doğrulandı |

Doğrulanmayan madde yok.

## Düzeltmeden sonra

Yeni paket: `tr-02102-1@2026-01.2`, tarih 2026-12-25. Aynı girdiler iki yoldan yeniden koştu; iki yol yine her girdide aynı sonucu verdi.

| # | Girdi | Yeni sonuç | Genel durum |
|---|---|---|---|
| 1 | TLS + `ML-KEM-768`, `bom-ref` yok | TLS `unknown`, KEM `quantum-safe`; anahtarlar `pqtrail-location:/components/0` ve `/1` | false |
| 2 | üç çelişkili varlık | CONFLICT, `unknown` | false |
| 3 | `ML_KEM_512` + `768`; `SLH-DSA-SHA2-128` + `192` | CONFLICT ve parametre bulgusu, `unknown` | false |
| 3 | `FrodoKEM-1976-AES` | PQ-PARAM-UNKNOWN, `unknown` | false |
| 4 | `SHA-256`, primitive yok ya da `unknown` | HASH (`info`), `na` | true |
| 5 | `Edwards25519`, `Edwards448` | `Ed25519` ve `Ed448` yazımıyla aynı üç bulgu | false |
| 6 | `ECDSA+ML-KEM-768`, `ECDH+ML-DSA-65` | CONFLICT, HYBRID yok; klasik parça tanındığı için zayıf okuma uygulanır: `quantum-vulnerable` | false |
| 7 | `RSA-3072+ML-KEM-1024` | `+ML-KEM-768` ile aynı: HYBRID, `quantum-safe` | true |
| 8 | `HMAC-SHA2-256-96` | `HMAC-SHA-256-96` ile aynı: MAC-TAGLEN, HMAC-TRUNCATION | false |
| 9 | iki AES girdisi | CONFLICT, `unknown` | false |
| 11 | `ConcatenationKDF` | NOT-COVERED, `unknown` | false |

### Örnek CBOM'lar (`example/`)

Sayılar bulgu sayısıdır.

| Dosya | | quantum-vulnerable | unknown | na | quantum-safe | toplam | Genel durum |
|---|---|---|---|---|---|---|---|
| keycloak | önce | 27 | 39 | 5 | 0 | 71 | false |
| keycloak | sonra | 24 | 40 | 5 | 0 | 69 | false |
| kafka | önce ve sonra | 6 | 6 | 3 | 0 | 15 | false |
| flick | önce ve sonra | 1 | 0 | 1 | 0 | 2 | false |

Keycloak farkı üç yerdedir: Ed25519 varlığının CONFLICT ve EC-CURVE-UNKNOWN bulguları kalktı, ConcatenationKDF `quantum-vulnerable` yerine `unknown` oldu. Bulgu metinlerindeki değerlendirme tarihi her satırda, DSA satırlarında son tarih ve atıf da değişti.

### Süre (madde 12)

`opa bench`, Keycloak örneği, OPA 1.23.2, Apple silikon, iki paket dönüşümlü üçer tur (tur başına iki ölçüm): ortanca 228–232 ms'den 146–147 ms'ye indi (oran 0,63). Yalnız bağdaştırıcı değişikliğiyle oran 0,47 idi (C2'nin ölçümü, 238 → 112 ms); yeni sınıflandırma denetimleri bunun bir kısmını geri alır. İncelemedeki 144 → 67 ms başka bir makinede ölçülmüştür.

## pqtrail'in diğer paketleri

Aynı girdiler öteki paketlerin kendi `findings` sorgusuyla koşuldu (tarih 2026-12-25). Bu paketlerde geçerli bir `ML-KEM-768` bulgu almaz; `ML-KEM-768` + `hash` ise çelişki sayılır ve `medium` bulgu alır. Yani çelişkili bir varlıkta bulgu olmaması sessiz geçiştir.

| Madde | Paket | Sonuç |
|---|---|---|
| 2 (primitive, OID) | `bafin-am-11-2026` (iki sürüm), `nis-cg-roadmap`, `pqc-leitlinie-de` | aynı hata: çelişkili varlık bulgu almaz |
| 5 (`Edwards25519`) | `bsi-ecc-hinweis` | aynı hata: fazladan `BSI-ECC-CURVE-UNKNOWN` (`info`) |
| 5 | `bafin-am-11-2026`, `nis-cg-roadmap`, `pqc-leitlinie-de` | sonuç değişmiyor (iki yazımda aynı bulgu) |
| 6 (hibrit roller) | `bafin-am-11-2026` (iki sürüm) | aynı hata: `BAFIN-AM-HYBRID` (`info`) |
| 6 | `nis-cg-roadmap`, `pqc-leitlinie-de` | aynı hata: bulgu yok |
| 3, 7, 8, 9 | hepsi | geçerli değil: parametre, anahtar boyu, HMAC ve AES bu paketlerde değerlendirilmez |
| 1, 4, 11, 12 | hepsi | bağdaştırıcı maddeleri; politikanın kendisinde değil |
| hepsi | `tr-02102-2`, `ietf-tls-baseline` | geçerli değil: yalnız TLS protokol varlıklarını değerlendirirler |

Bu paketler bu oturumda düzeltilmedi. Yayımlanmış sürümler değişmez; düzeltme yeni sürüm ister (`docs/notes/insan-gerekli.md`). `tr-02102-1@2026-01` ve `@2026-01.1` da hatalı sınıflandırmayı taşır; yerine `@2026-01.2` geçer.

### Diğer paketlerde düzeltmeden sonra

Yeni sürümler, tarih 2026-12-25: `bafin-am-11-2026@2026-12-07.2` (`@2026-12-07.1` üzerine), `pqc-leitlinie-de@2026-09-11.1`, `bsi-ecc-hinweis@2026-12-18.1`. Üçü de `tr-02102-1@2026-01.2`'nin sınıflandırma bloğunu taşır ("Rules of this block" satırından sonrası aynıdır; `TestSharedClassification` denetler). Kurallar, mesajlar, atıflar, dereceler ve son tarihler değişmedi. Girdiler yukarıdakilerdir, her paketin kendi `findings` sorgusuyla `opa eval` (OPA 1.23.2) üzerinden koşuldu; her yeni dizinde `pr467_test.rego` aynı girdileri sınar.

| # | Girdi | Paket | Önce | Sonra |
|---|---|---|---|---|
| 2 | `ML-KEM-768` (`kem`) + RSA OID; `ML-KEM-768` (`signature`); `ML-DSA-65` (`kem`) | `bafin-am-11-2026` | bulgu yok | BAFIN-AM-INVENTORY (`medium`, "contradict each other") |
| 2 | aynı | `pqc-leitlinie-de` | bulgu yok | LEITLINIE-NOT-ASSESSED (`medium`) |
| 2 | aynı | `bsi-ecc-hinweis` | bulgu yok | bulgu yok (eliptik eğri varlığı değil); varlık artık PQ sayılmıyor |
| 5 | `Ed25519` + `curve: Edwards25519` | `bsi-ecc-hinweis` | BSI-ECC-CURVE25519 ve BSI-ECC-CURVE-UNKNOWN | yalnız BSI-ECC-CURVE25519 (`curve: Ed25519` ile aynı) |
| 5 | `Ed448` + `curve: Edwards448` | `bsi-ecc-hinweis` | bulgu yok | bulgu yok (değişmedi) |
| 5 | iki yazım | `bafin-am-11-2026`, `pqc-leitlinie-de` | MIGRATION / MEDIUM-RISK | aynı (değişmedi) |
| 6 | `ECDSA+ML-KEM-768` (`kem`), `ECDH+ML-DSA-65` (`signature`) | `bafin-am-11-2026` | BAFIN-AM-HYBRID (`info`) | HYBRID yok; klasik okuma: BAFIN-AM-MIGRATION (`medium`) ve BAFIN-AM-INVENTORY (`medium`) |
| 6 | aynı | `pqc-leitlinie-de` | bulgu yok | klasik okuma: LEITLINIE-MEDIUM-RISK (`medium`) ve LEITLINIE-NOT-ASSESSED (`medium`) |
| 6 | aynı | `bsi-ecc-hinweis` | bulgu yok | klasik okuma: BSI-ECC-CURVE-UNKNOWN (`info`; ad eğri söylemez) |

Geçerli girdilerin sonucu değişmedi: `ML-KEM-768` (`kem`), `ML-DSA-65` (`signature`), uygun OID'li `ML-KEM-768`, `X25519+ML-KEM-768`, `X25519MLKEM768` ve `Ed25519+ML-DSA-65` öncekiyle aynı bulguyu alır (`bafin-am-11-2026`'da uyan hibrit yalnız BAFIN-AM-HYBRID, öteki iki pakette bulgu yok). `internal/export/cbomkit` içindeki `TestPR467VersionsChangeOnlyTheReportedAssets`, eski ve yeni sürümü JS/TS korpusunun beklenen CBOM'larında, `small`, `edge` ve Keycloak biçimli test CBOM'unda karşılaştırır: bulgular yalnız yukarıdaki varlıklarda değişir; `bsi-ecc-hinweis`'te ayrıca Keycloak biçimli CBOM'daki `Ed25519` + `Edwards25519` varlığında (madde 5).

Bilinen sınırlar:

- Bu paketler parametre kümesini değerlendirmez. Aynı şemanın başka parametre kümesinin OID'i (`ML-KEM-768` + ML-KEM-512 OID'i) çelişki sayılmaz; `tr-02102-1@2026-01.2` bunu CONFLICT ile raporlar.
- `bsi-ecc-hinweis@2026-12-18.1` Edwards adlarını yalnız `curve`/`ellipticCurve` alanında okur. Varlık adındaki eğri listesi değişmedi: adı `EdDSA-Edwards25519` olan, eğri alanı olmayan varlık BSI-ECC-CURVE-UNKNOWN alır.
- `nis-cg-roadmap@2025-06` düzeltilmedi ve yeni sürümü yok, çünkü hiçbir yayımlanmamış profilde yer almıyor (`de-finance@2027-01` yerine `pqc-leitlinie-de` kullanır; `de-finance@2026-12` yayımlanmıştır). Madde 2 ve 6'daki hata orada sürer: çelişkili PQ varlığı ve parçaları uyuşmayan hibrit bulgu almaz. Paketin `UNVERIFIED.md` dosyası da paket özetine girdiği için bu sınır orada yazılamaz.
- `de-finance@2026-12` ve bütün yayımlanmış paket sürümleri değişmedi (`internal/policy/published_test.go`); `de-finance@2027-01` henüz yayımlanmadığı için yeni sürümlere geçti.
