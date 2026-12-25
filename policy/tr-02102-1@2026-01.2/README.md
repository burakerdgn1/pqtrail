# tr-02102-1

BSI TR-02102-1 (sürüm 2026-01, 23.01.2026) ve BSI "Notes on recent developments concerning Classic McEliece" (29.09.2026) için Rego kural alt kümesi. Paket `pqtrail.tr02102_1`, çıktı `data.pqtrail.tr02102_1.findings`, ref `tr-02102-1@2026-01.2`.

Metnin niteliği: BSI teknik kılavuzu, **öneri**. Listelenmeyen mekanizma kendiliğinden güvensiz sayılmaz (1.1, s. 18). BSI bu paketi incelemedi.

## 2026-01.1 sürümüne göre değişiklik

Kurallar, eşikler ve son tarihler aynıdır; değişen, varlıkların sınıflandırılması ve CONFLICT mesajıdır. Dayanak CBOMkit PR #467 incelemesidir (23.12.2026). Yeniden üretim: `docs/upstream/cbomkit-pr467-repro.md`. Testler: `pr467_test.rego`.

- **PQ adı ve primitive:** İmza şeması `kem`/`key-agree`/`pke` ile, KEM `signature` ile gelirse CONFLICT; varlık PQ sayılmaz.
- **PQ adı ve OID:** `cryptoProperties.oid` klasik, simetrik ya da başka bir PQ şemasının OID'i ise CONFLICT. Aynı şemanın başka parametre kümesiyse CONFLICT ve zayıf küme geçerlidir. Bilinmeyen OID çelişki sayılmaz.
- **PQ parametreleri:** Ad, parametre ve OID aynı biçimde okunur (`_`, `-` ve boşluk eşdeğer), yalnız tam sayılar sayılır: `ML_KEM_512` 512'dir, `FrodoKEM-1976` 976 değildir. SLH-DSA'da `s`/`f` eki olmadan da küme okunur; SHA2/SHAKE ya da s/f farkı da CONFLICT'tir. Hash uzunluğu parametre sayılmaz.
- **PQ ailesi ve ad:** `algorithmFamily` PQ iken ad simetrik bir şemayı ya da başka bir PQ şemasını söylüyorsa CONFLICT. LMS ile XMSS artık ayrı şemalardır.
- **Hibritler:** İki parça aynı işe yaramalıdır (imza ya da anahtar kurma). `ECDSA+ML-KEM-768` ve `ECDH+ML-DSA-65` CONFLICT alır, HYBRID almaz. Yalın RSA, PKCS#1 v1.5 ve NIST/SEC/Brainpool eğrileri iki işe de uyar.
- **Hibritte RSA boyu:** Yalnız RSA parçasından okunur; `parameterSetIdentifier` PQ parçasına aittir.
- **Eğriler:** `Edwards25519` = Curve25519, `Edwards448` = Curve448.
- **HMAC:** Hash ve sondaki etiket uzunluğu tek yerde ayrıştırılır; `HMAC-SHA2-256-96` ile `HMAC-SHA-256-96` aynı sonucu verir.
- **AES boyu:** Ad, `parameterSetIdentifier`, OID ve `pqtrail:keySize` içindeki bütün boylar toplanır; 128/192/256 dışı ya da birbirini tutmayan boy CONFLICT'tir. AES-CMAC, AES-GMAC ve AES-KW dahildir.
- **Simetrik varlıkta başka çelişkiler:** Asimetrik primitive'li AES, anahtar kurma primitive'li MAC, asimetrik OID'li AES/hash/MAC ve adındakinden başka bir hash'in OID'ini taşıyan hash/HMAC CONFLICT alır.
- **`is_hash_function`:** CBOMkit dışa aktarımı için yeni yüklem; bulgu üretmez.
- **Alan tipleri:** Sayı olarak yazılmış alanlar (`"parameterSetIdentifier": 768`) okunur, yanlış tipteki alanlar yok sayılır; bulgu düşmez.

2026-01 sürümünden farkı ayrıca TR02102-1-DSA kuralının son tarihidir (2028-12-31 yerine 2029-12-31, sürüm 2026-01.1 ile geldi; gerekçe `UNVERIFIED.md`). Eski sürümler `policy/tr-02102-1/` ve `policy/tr-02102-1@2026-01.1/` içinde değişmeden durur.

- Girdi: `{"bom": <CycloneDX 1.6 ya da 1.7 CBOM>, "evaluation_date": "YYYY-MM-DD", "protection_need": "very-high" (isteğe bağlı), "context": {...} (isteğe bağlı)}`
- Bulgu: `{rule_id, severity, deadline, message, asset_ref, source{document,version,section,page}, locations[{location,line}], criticality (isteğe bağlı)}`
- Bağlam: `context.assets[<bom-ref>].criticality` (`none`, `normal`, `high`, `critical`) bulguya aynen kopyalanır; önem derecesini değiştirmez. Bağlam yoksa veya değer tanınmıyorsa alan yazılmaz.
- Son tarih (`deadline`) değerlendirme tarihinden önceyse önem derecesi `critical` olur.
- **Önem dereceleri pqtrail'in kendi yargısıdır.** TR derece vermez; atıf yalnız kuralın dayandığı metni gösterir.
- Sayfa numaraları İngilizce PDF'e göredir; bölüm numaraları Almanca baskıyla aynıdır.
- Doğrulanamayan eşikler kodlanmadı; yorumlar, sınırlar ve hiçbir tarayıcının henüz üretmediği alanlar `UNVERIFIED.md` içinde.
- `data.json` paket adı, sürümü ve sorguyu taşır; `internal/policy.Load` sürümü ref ile karşılaştırır. Paket özeti (digest) bu klasördeki tüm dosyaları (testler ve belgeler dahil) kapsar.

## Sınıflandırma ilkeleri

- Varlıklar `components[]` içinde her derinlikte ve `metadata.component` altında toplanır. `pedigree`, `metadata.tools` ve `formulation` altındakiler ürünü anlatmadığı için değerlendirilmez.
- Adlar bütün olarak ya da sözcük sınırında eşleşir, alt dize olarak eşleşmez. PQ sayılmak için ad bilinen bir PQ ya da hibrit adın tamamı olmalı veya `algorithmFamily` PQ olmalı; başka hiçbir alan buna karşı çıkmamalıdır.
- Ad ile alanlar çelişirse zayıf okuma uygulanır (klasik aile, kısa anahtar, kısa eğri, düşük parametre kümesi, kötü mod), CONFLICT yazılır ve varlık hiçbir "uygun" (info) bulgu almaz.
- Değerlendirilemeyen her varlık açık bir bulgu alır: UNRESOLVED, CONFLICT, NOT-COVERED ya da ilgili `*-UNKNOWN` kuralı.

## Sürüm adı ve kaynaklar

`2026-01.2` içindeki `2026-01` TR-02102-1 baskısını, `.2` paketin düzeltme sırasını adlandırır; paket TR'den sonra çıkan bir BSI notunu da içerir. Kullanılan her belge kendi sürümü ve PDF özetiyle `data.json` içindeki `pqtrail.policy.sources` listesindedir, her bulgu da kaynağını `source.document` ve `source.version` ile taşır. Bir test, atıf yapılan belgelerin bu listede olduğunu kontrol eder.

| Belge | Sürüm | Kurallar |
|---|---|---|
| BSI TR-02102-1 | 2026-01 | aşağıdakiler dışında hepsi |
| BSI Hinweise Classic McEliece | 2026-09-29 | TR02102-1-MCELIECE |
| BSI TR-02102-2 | 2026-01 | TR02102-1-DSA mesajındaki tarih okuması |
| pqtrail policy tr-02102-1 | 2026-01.2 | TR02102-1-UNRESOLVED, TR02102-1-CONFLICT (BSI ifadesi değil, ölçüm sınırı) |

## Kural kataloğu

Kural kimliklerinin tamamı `TR02102-1-` önekiyle başlar.

### Ölçüm sınırı

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-UNRESOLVED | algoritma statik belirlenemedi | medium | – | unresolved assets (S1) | – |
| TR02102-1-CONFLICT | ad ile alanlar (aile, eğri, parametre, mod, primitive, OID, anahtar boyu) çelişiyor ya da algoritmaya uymayan bir birleşim veya anahtar boyu yazıyor; zayıf okuma uygulanır | medium | – | conflicting asset data (S1) | – |
| TR02102-1-NOT-COVERED | hiçbir kural eşleşmedi | low | – | 1.1 | 18 |

### Klasik asimetrik: geçiş tarihleri

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-CLASSIC-KA | klasik anahtar anlaşması / taşıma tek başına | medium | 2031-12-31 | 2.1, 2.3 (Table 2.2) | 28, 30 |
| TR02102-1-CLASSIC-KA | kullanımı belirlenemeyen RSA anahtarı (mesaj imza için 2035'i de söyler) | medium | 2031-12-31 | 2.1, 2.3 (Table 2.2), 5.3.1 | 28, 30, 52 |
| TR02102-1-CLASSIC-KA-VH | `protection_need=very-high` | high | 2030-12-31 | 2.1 | 28 |
| TR02102-1-CLASSIC-SIG | klasik imza | low | 2035-12-31 | 2.1, 5.3 | 28, 52 |
| TR02102-1-DSA | DSA kullanımı (tarih iki türlü yazılmış: `UNVERIFIED.md`) | medium | 2029-12-31 | 5.3.2 (Remark 5.5), Table 5.3, Table 1.1, version history (2024-01) | 53, 51, 18, 2 |

### Klasik asimetrik: anahtar boyu ve eğri

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-RSA-KEYLEN | modül < 3000 bit | high | – | 5.3.1 | 52 |
| TR02102-1-RSA-KEYLEN | modül < 3000 bit | high | – | 2.3.2 | 33 |
| TR02102-1-DH-KEYLEN | p < 3000 bit | high | – | 2.3.5 | 36 |
| TR02102-1-DSA-KEYLEN | p < 3000 bit | high | – | 5.3.2 | 53 |
| TR02102-1-SUBGROUP-UNKNOWN | DH: q mertebesi (≥ 2^250) bu varlıktan görülemiyor | low | – | 2.3.5 | 36 |
| TR02102-1-SUBGROUP-UNKNOWN | DSA: q uzunluğu (≥ 250 bit) görülemiyor; koşul ve sayfa Almanca baskıdan | low | – | 5.3.2 (German edition) | 58 |
| TR02102-1-KEYLEN-UNKNOWN | RSA/DH/DSA boyu belirlenemedi | medium | – | 2.3.2, 2.3.5, 5.3.1, 5.3.2 | 33, 36, 52, 53 |
| TR02102-1-EC-KEYLEN | mertebe < 250 bit | high | – | 2.3.6, 5.3.3 | 37, 54 |
| TR02102-1-EC-CURVE-UNKNOWN | eğri ya da mertebesi belirlenemedi | medium | – | 2.3.6, 5.3.3 | 37, 54 |
| TR02102-1-EC-PARAMS | Tablo B.3 dışı eğri | low | – | B.3 (Table B.3) | 75 |
| TR02102-1-EDDSA-NOT-LISTED | EdDSA Tablo 5.3'te yok | low | – | 5.3 (Table 5.3) | 51 |

### RSA dolgusu, imza hash'i, ECIES

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-RSA-PKCS1V15 | PKCS#1 v1.5 dolgusu (şifreleme ve imza; `RSA1_5` dahil) | medium | – | 1.5, 2.3.2 (Table 2.4), 5.3.1 (Table 5.4) | 22, 33, 52 |
| TR02102-1-RSA-PADDING | dolgusuz RSA (`padding=raw`) | high | – | 2.3.2 (Table 2.4) | 33 |
| TR02102-1-RSA-PADDING | dolgusuz RSA (`padding=raw`) | high | – | 5.3.1 (Table 5.4) | 52 |
| TR02102-1-RSA-SIG-PADDING-UNKNOWN | imza dolgusu belirlenemedi | low | – | 5.3.1 (Table 5.4) | 52 |
| TR02102-1-RSA-OAEP | OAEP dolgusu | info | – | 2.3.2 (Table 2.4) | 33 |
| TR02102-1-RSA-PSS | PSS dolgusu | info | – | 5.3.1 (Table 5.4) | 52 |
| TR02102-1-SIG-HASH | imzada Tablo 4.1 dışı hash | medium | – | 5.3, 4 (Table 4.1) | 51, 47 |
| TR02102-1-ECIES | ECIES; bileşenler ayrıca kontrol edilmeli | info | – | 2.3.4 | 35 |

### Hash

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-MD5 | MD5 (HMAC/HKDF dışında) | critical | – | 1.1, 4 (Table 4.1) | 19, 47 |
| TR02102-1-SHA1 | SHA-1 hash ya da imza içinde | critical | – | 4 (Remark 4.2) | 47 |
| TR02102-1-HASH-LEN | çıktı < 240 bit (SHA-224, RIPEMD-160 vb.) | medium | – | 1.1, 4 (Table 4.1) | 19, 47 |
| TR02102-1-HASH-UNLISTED | MD2, MD4 | critical | – | 1.1, 4 (Table 4.1) | 19, 47 |
| TR02102-1-HASH-UNLISTED | Tablo 4.1 dışı bilinen hash (Whirlpool, BLAKE2, SM3…) | medium | – | 4 (Table 4.1) | 47 |
| TR02102-1-HASH | SHA-2 / SHA-3 | info | – | 4 (Table 4.1) | 47 |

### MAC

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-MAC | HMAC (Tablo 4.1 hash'i), KMAC, AES ile CMAC/GMAC | info | – | 5.2 (Tables 5.1, 5.2) | 50 |
| TR02102-1-MAC-KEYLEN | anahtar < 128 bit (KMAC256: < 256) | high | – | 5.2 (Table 5.2) | 50 |
| TR02102-1-MAC-TAGLEN | etiket < 96 bit (HMAC: < 128) | medium | – | 5.2 (Table 5.2) | 50 |
| TR02102-1-HMAC-TRUNCATION | HMAC etiketi hash çıktısının yarısından kısa (Almanca okuma) | low | – | 5.2 | 50 |
| TR02102-1-MAC-CIPHER | CMAC/GMAC, AES dışı blok şifreyle | medium | – | 5.2 (Table 5.1), 3.1 (Table 3.1) | 49, 50, 40 |
| TR02102-1-MAC-CIPHER-UNKNOWN | CMAC/GMAC, blok şifre belirtilmemiş | low | – | 5.2 (Table 5.1), 3.1 (Table 3.1) | 49, 50, 40 |
| TR02102-1-SHA1-HMAC | HMAC veya HKDF içinde SHA-1 | medium | – | 4 (Remark 4.2) | 47 |
| TR02102-1-HMAC-MD5 | HMAC veya HKDF içinde MD5 | high | – | 5.2 (Table 5.1), 4 (Table 4.1) | 50, 47 |
| TR02102-1-HMAC-HASH | HMAC/HKDF, Tablo 4.1 dışı hash | medium | – | 5.2 (Table 5.1), 4 (Table 4.1) | 49, 50, 47 |
| TR02102-1-HMAC-HASH-UNKNOWN | HMAC/HKDF hash'i belirlenemedi | low | – | 5.2 (Table 5.1), 4 (Table 4.1) | 49, 50, 47 |

### Simetrik şifreleme

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-AES | AES, belirlenmiş ve önerilen modda | info | – | 3, 3.1 (Table 3.1) | 40 |
| TR02102-1-ECB | ECB modu | critical | – | 3.1.1 (Table 3.2) | 41, 42 |
| TR02102-1-MODE | Tablo 3.2 dışı mod (CFB, OFB, XTS…) | medium | – | 3.1.1 (Table 3.2) | 42 |
| TR02102-1-MODE-UNKNOWN | AES modu belirlenemedi (ECB dışlanamaz) | medium | – | 3.1.1 (Table 3.2) | 41, 42 |
| TR02102-1-DES | DES/3DES | high | – | 3.1 (Table 3.1) | 40, 41 |
| TR02102-1-BLOCK-CIPHER | 64 bit bloklu şifre (Blowfish, RC2, IDEA, CAST5…) | high | – | 1.1, 3.1 (Table 3.1) | 19, 40, 41 |
| TR02102-1-BLOCK-CIPHER | AES dışı diğer blok şifre (Camellia, ARIA, SEED, SM4…) | medium | – | 3.1 (Table 3.1) | 40, 41 |
| TR02102-1-RC4 | RC4 | critical | – | 3.2 | 44 |
| TR02102-1-STREAM | ChaCha20, Salsa20 ve diğer adanmış akış şifreleri | low | – | 3.2 | 44 |
| TR02102-1-STATIC-IV | `pqtrail:staticIV=true` | critical | – | 3.1.2, B.2 | 43, 74 |
| TR02102-1-AEAD-TAGLEN | GCM/CCM etiketi < 96 bit | medium | – | 3.1.2 | 42, 43 |
| TR02102-1-GCM-IVLEN | GCM, GCM-SIV, GMAC IV ≠ 96 bit | medium | – | 3.1.2, 5.2 | 42, 43, 50 |
| TR02102-1-GCM-SIV-KEYLEN | AES-192 ile GCM-SIV | medium | – | 3.1.2 | 43 |
| TR02102-1-KEYWRAP | AES-KW / KWP | info | – | 3.3 | 45 |

### Anahtar türetme ve parola

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-HKDF | HKDF, Tablo 4.1 hash'iyle | info | – | B.1.1 (Table B.1) | 73 |
| TR02102-1-ARGON2ID | Argon2id | info | – | B.1.2 | 74 |
| TR02102-1-ARGON2-VARIANT | Argon2i, Argon2d ya da varyantı belirsiz | low | – | B.1.2 | 74 |
| TR02102-1-PBKDF | PBKDF2, scrypt, bcrypt | low | – | B.1.2 | 74 |

### Kuantum güvenli

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-HYBRID | adın tamamı bilinen bir PQ + klasik birleşimi | info | – | 2.1, 2.2 (Table 2.1) | 28, 29 |
| TR02102-1-HYBRID | adın tamamı bilinen bir PQ + klasik birleşimi | info | – | 5.3.4 | 54 |
| TR02102-1-MLKEM | 768 / 1024 | info | – | 2.1, 2.4, 2.4.3 (Table 2.7) | 28, 37, 38 |
| TR02102-1-MLKEM-PARAM | 512 | medium | – | 2.4.3 (Table 2.7) | 38 |
| TR02102-1-FRODOKEM | 976 / 1344 | info | – | 2.4.1 (Table 2.5) | 37, 38 |
| TR02102-1-FRODOKEM-PARAM | 640 | medium | – | 2.4.1 (Table 2.5) | 38 |
| TR02102-1-MCELIECE | Classic McEliece | medium | – | What does this mean for the use of Classic McEliece? | 1 |
| TR02102-1-MCELIECE-PARAM | Tablo 2.6 dışı küme | medium | – | 2.4.2 (Table 2.6) | 38 |
| TR02102-1-HQC | HQC henüz önerilmiyor (niyet beyanı) | low | – | 2.4.4 | 38, 39 |
| TR02102-1-HQC-PARAM | kategori 1 (HQC-128 / HQC-1) | medium | – | 2.4.4 | 39 |
| TR02102-1-MLDSA | 65 / 87 | info | – | 5.3.4, 5.3.4.2 (Table 5.7) | 54, 55 |
| TR02102-1-MLDSA-PARAM | 44 | medium | – | 5.3.4.2 (Table 5.7) | 55 |
| TR02102-1-SLHDSA | 192 / 256 | info | – | 5.3.4, 5.3.4.1 (Table 5.6) | 54, 55 |
| TR02102-1-SLHDSA-PARAM | 128 | medium | – | 5.3.4.1 (Table 5.6) | 55 |
| TR02102-1-PQ-PREHASH | HashML-DSA, HashSLH-DSA | info | – | 5.3.4.1 (Remark 5.9), 5.3.4.2 (Remark 5.10) | 55 |
| TR02102-1-STATEFUL-HBS | XMSS, LMS/HSS | info | – | 5.3.4.3 (Table 5.8) | 55, 56 |
| TR02102-1-PQ-PARAM-UNKNOWN | ML-KEM/ML-DSA/SLH-DSA/FrodoKEM kümesi belirsiz | medium | – | 2.4.1, 2.4.3, 5.3.4.1, 5.3.4.2 (Tables 2.5, 2.7, 5.6, 5.7) | 38, 55 |

### Rastgele sayı üreteci

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-RNG | PTG.3, DRG.3, DRG.4, DRT.1 | info | – | 8, 8.2, 8.5 | 63, 64, 66, 67 |
| TR02102-1-RNG | NTG.1: tohum için uygun, tek kaynak olarak uzman görüşü | info | – | 8.3, 8.5 | 67, 68 |
| TR02102-1-RNG-CLASS | PTG.1, PTG.2, DRG.1, DRG.2 | medium | – | 8 | 63, 64 |
| TR02102-1-RNG-UNSPECIFIED | sınıfı belirlenemeyen üreteç (ör. CSPRNG) | low | – | 8, 8.2, 8.5.1 (Remark 8.1) | 63, 64, 66, 68 |

### Sertifika, protokol ve anahtar dosyası

Sertifika varlığı imzasına göre değerlendirilir: `CLASSIC-KA`, `CLASSIC-KA-VH`, `KEYLEN-UNKNOWN`, `EC-CURVE-UNKNOWN` ve `SUBGROUP-UNKNOWN` ona uygulanmaz; klasik imzada `CLASSIC-SIG` alır. Açık anahtarı kendi algoritma varlığında değerlendirilir.

| Kural | Koşul | Derece | Son tarih | Bölüm | Sayfa |
|---|---|---|---|---|---|
| TR02102-1-TLS-SCOPE | TLS protokol varlığı; değerlendirmesi `tr-02102-2` paketinde | info | – | 1 | 18 |
| TR02102-1-PRIVATE-KEY-STORAGE | şifresiz RSA özel anahtar dosyası | low | – | 2.3.2 | 32 |

Test: `opa test 'policy/tr-02102-1@2026-01.2'` ve `opa check --strict 'policy/tr-02102-1@2026-01.2'`. Paketin sürümleri aynı Rego paket adını kullanır, bu yüzden her klasör ayrı test edilir.
