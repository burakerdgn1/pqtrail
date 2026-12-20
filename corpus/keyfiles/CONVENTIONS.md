# Anahtar ve sertifika dosyaları korpusu: sözleşme

`docs/plan/F3.md` ("Sertifika ve anahtarlar", "Ölçüm") ve `docs/plan/F1.md` (S1, S2, kanonik adlar) temel alınır. Planın açık bıraktığı her nokta **[okuma n]** ile işaretlidir; korpusu yazan ajan tarayıcı kodunu ve çıktısını görmeden karar vermiştir. Bir okuma yanlışsa burada ve tariflerde gerekçesiyle değiştirilir, ölçüm sonucuna bakılarak değiştirilmez.

Bu dosyanın 1–3. bölümleri `corpus/tls` ve `corpus/image` için de geçerlidir.

## 1. Düzen ve ayrılmış küme

- Örnek başına bir tarif: `dev/NNN-ad.json` ya da `heldout/NNN-ad.json`. Anahtar, sertifika, depo, imaj ve sunucular test sırasında `internal/measure` tarafından üretilir; repoda özel anahtar yoktur (R5, testle denetlenir).
- **Tarayıcı yazarları `heldout/` klasörlerini okuyamaz**, oradaki örneklere göre kod düzeltemez. Ölçüm raporu ayrılmış küme için yalnız sayı basar (`WriteText(w, false)`); ayrıntıyı yalnız entegrasyonu yapan ajan görür ve yazara iletmez.
- Ayrım ölçümden önce mekanik olarak yapıldı: numarası 3'e bölünen örnek ayrılmıştır. Kategorilere göre dengelenmedi. Rapor iki kümeyi ayrı verir.

Tarif alanları: `keys` (ad → algoritma), `certs`, `files[].parts[]`, `expect`, `unscored`, `mustSkip`, `allowError`. Tanımları `internal/measure/recipe.go` içindedir.

## 2. Demet

`konum | satır | tür | ad | primitive | resolution`. Algoritmalar için F1 S2 demetinin aynısıdır; `tür` (varlık tipi) eklenmiştir, çünkü S2 yalnız algoritmaları bilir.

| tür | ad | primitive alanı |
|---|---|---|
| `algorithm` | bileşenin `name` değeri | `algorithmProperties.primitive` |
| `certificate` | bileşenin `name` değeri (`X.509 <imza algoritması>`) | boş |
| `material` | `relatedCryptoMaterialProperties.type` | boş |
| `protocol` | `tls <sürüm>` (`protocolProperties.type` ve `version`) | boş |
| `cipher-suite` | `protocolProperties.cipherSuites[].name` | protokol sürümü |
| `library` | paket adı | paket sürümü |

- **[okuma 1]** Plan anahtar varlığının `name` değerini tanımlamaz; ölçülmez, yerine `type` karşılaştırılır. Algoritma adı zaten `algorithm` bileşeninde ölçülür.
- Tarifte konum `yol#parça` yazılır; araç bunu parçanın başladığı satıra çevirir. `*` ad ve primitive için jokerdir.
- `unscored`: planın hiç belirlemediği bulgular. Bulunursa ne TP ne FP sayılır, ayrı sayaçta (`unscored`) görünür. Her örnekte açıkça yazılıdır.

## 3. Sayım

- Çoklu küme karşılaştırması `measure.ts` ile aynıdır: TP/FP/FN, precision = TP/(TP+FP), recall = TP/(TP+FN), çözülemedi oranı = bulunan unresolved / bulunan.
- Farklar: (a) payda boşsa değer `n/a`'dır, 1,0 değil; `n/a` eşiği geçmez. (b) Aynı varlığın aynı konum ve satırdaki ikinci occurrence'ı bir kez sayılır, `duplicates` sayacına yazılır; çünkü plan occurrence üstverisini (symbol, bağlam) tanımlamaz. Farklı varlıklar (ör. iki ayrı sertifika) ayrı sayılır. (c) Konumsuz kripto varlığı FP'dir; `measure.ts` onu hiç görmez.
- Tarayıcı hata döndürürse örneğin tüm beklenenleri FN'dir (`allowError` olan düşmanca girdiler dışında).
- Precision/recall dışında `violations` raporlanır: CycloneDX 1.7 şeması, `pqtrail:source` değeri (`keyfile` | `tls` | `image`), çıktıda ya da hatada gizli değer (ham, hex, base64), iki taramanın farklı çıktı vermesi, beklenmeyen hata.
- `skipListed x/y`: okunamayan y girdiden x tanesi `metadata.properties` içinde adı `pqtrail:` ile başlayıp `.skipped.` içeren bir özelliğin değerinde yoluyla geçiyor. **[okuma 2]** Plan özelliğin biçimini vermez; bu yüzden yalnız yolun geçmesi aranır ve sonuç precision/recall'a karışmaz.

## 4. Konum ve satır

- Konum: taranan köke göreli, `/` ayraçlı yol. Sembolik bağ izlenmez; hedef dosya kökün altındaysa kendi yoluyla bir kez sayılır.
- PEM: satır, bloğun `-----BEGIN` satırıdır (1 tabanlı); öndeki metin ve CRLF satır sayısını bozmaz.
- **[okuma 3]** DER, PKCS#12, JKS/JCEKS gibi ikili dosyalarda satır yoktur; tarayıcı satır yazsa da karşılaştırılmaz.
- **[okuma 4]** Dosya türünü içerik belirler, uzantı değil.

## 5. Ne sayılır

**Sertifika** (PEM bloğu ya da DER): 1 `certificate` + imza algoritması + açık anahtar algoritması.
- **[okuma 5]** İmza ve anahtar algoritmasının adı aynıysa (Ed25519, ML-DSA) o blokta algoritma bir kez sayılır. Aynı bloğun açık anahtarı için ayrıca `public-key` varlığı **beklenmez**; plan `subjectPublicKeyRef` ve algoritma bileşeni ister.
- Süresi dolmuş, henüz geçerli olmayan ve kendinden imzalı sertifikalar sayılır. İmza doğrulanmaz.

**Anahtar**: 1 `material` (`private-key` | `public-key`) + 1 `algorithm`.
- **[okuma 6]** Özel anahtar dosyasındaki açık kısım ayrı bir `public-key` değildir.
- `EC PARAMETERS` bloğu anahtar değildir, sayılmaz.

**Şifreli özel anahtar**: 1 `material|private-key` `unresolved` + okunabilen şifreleme algoritmaları (şifre ve KDF).
- **[okuma 7]** KDF, şifreleme şemasının parçasıdır: PBES2 için `AES-256-CBC` ve `PBKDF2-HMAC-SHA-256`. PRF yazılmamışsa ASN.1 varsayılanı geçerlidir (`PBKDF2-HMAC-SHA-1`).
- OpenSSH biçiminde açık kısım şifresizdir: algoritma `resolved`, anahtar varlığı `unresolved`; `aes256-ctr` → `AES-256-CTR`, `bcrypt` → `bcrypt`.
- Geleneksel PEM (`DEK-Info`): yalnız şifre. `RSA` aile adı ve adsız KDF `unscored`.
- Ek bir `UNRESOLVED` algoritma bileşeni `unscored`.

**Kap** (PKCS#12, JKS, JCEKS): 1 `material` `unresolved`, türü ölçülmez (`*`).
- PKCS#12: ayrıca şifre, KDF ve `HMAC-SHA-1` / `HMAC-SHA-256`. 3DES PBE için `DES-EDE3-CBC`; adsız PKCS#12 KDF'i `unscored`.
- **[okuma 8]** Plan "kap raporlanır, içerik `unresolved` olur" der; tek çözülememiş varlık beklenir. Kap için ek bir `resolved` varlık `unscored`.
- **[okuma 9]** JKS/JCEKS bütünlük ve anahtar koruma algoritmalarının kanonik adı yoktur, düz metin duran sertifikalar ise "yalnız dış yapısı okunur" cümlesi yüzünden tartışmalıdır: ikisi de `unscored`.

**Bilinmeyen OID**: algoritma `UNRESOLVED`, `unresolved`; primitive konumdan biliniyorsa odur (imza → `signature`), yoksa `unknown`.
- **[okuma 10]** Anahtarın algoritması bilinmiyorsa anahtar varlığı da `unresolved`. İmza OID'i bilinmeyen sertifikanın adı `X.509 UNRESOLVED`, `unresolved`. İmzası bilinen, anahtarı bilinmeyen sertifika `resolved`.

**Sayılmaz**: yer tutuculu belge metni, base64 gürültüsü, rastgele bayt, başka zırhlı biçimler (PGP, age), özet listeleri. Hasarlı PEM/DER (END yok, kesik gövde) varlık üretmez, `skipped` listesinde geçer; aynı dosyadaki sağlam bloklar sayılır.

## 6. Adlar

| ad | primitive |
|---|---|
| `RSA-<bit>` (anahtar) | `pke` |
| `RSASSA-PKCS1-<hash>`, `RSA-PSS-<hash>`, `ECDSA-<hash>` (sertifika imzası) | `signature` |
| `ECDSA-P-224/256/384/521`, `ECDSA-secp256k1` (EC anahtarı) | `signature` |
| `Ed25519`, `Ed448`, `ML-DSA-<n>`, `SLH-DSA-SHA2-128s` vb. | `signature` |
| `X25519`, `X448` | `key-agree` |
| `ML-KEM-<n>` | `kem` |
| `AES-<bit>-CBC/CTR`, `DES-EDE3-CBC` | `block-cipher` |
| `PBKDF2-HMAC-<hash>`, `bcrypt` | `kdf` |
| `HMAC-<hash>` | `mac` |

- **[okuma 11]** F1, hash'i bilinen ama eğrisi bilinmeyen ECDSA imzası için ad vermez (sertifikadaki imza OID'i eğriyi söylemez). `RSASSA-PKCS1-<hash>` kalıbıyla `ECDSA-<hash>` kullanılır; hash'i atmak SHA-1'i gizlerdi, eğriyi yazmak tahmin olurdu.
- **[okuma 12]** `id-ecPublicKey` anahtarı, `corpus/jsts` kararıyla aynı biçimde `ECDSA-<eğri>` sayılır.

## 7. Korpus dışı (planda tanımı yok, ölçülmez)

CSR, CRL, DH parametreleri, tek satırlık SSH açık anahtarı / `authorized_keys`, JWK, YAML ya da JSON içine gömülü PEM, kompozit OID'ler, brainpool eğrileri, DSA, atlanacak klasörler (`.git`, `node_modules`). SLH-DSA, Ed448 ve bilinmeyen algoritmaların imzaları doğru uzunlukta rastgele veridir; şifreli OpenSSH anahtarının şifreli bölümü de öyledir.
