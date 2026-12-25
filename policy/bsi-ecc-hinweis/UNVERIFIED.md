# Doğrulanamayan / yorum gerektiren noktalar (bsi-ecc-hinweis)

Kaynak: `docs/sources/BSI-TR-02102-Anwendungshinweise-2026-12-18-de.html`, bölüm "Aktuelle Anwendungshinweise der TR-02102 aufgrund neuer KI-Fortschritte". "Abs." başlıktan sonraki paragrafın sırasıdır.

## Metinde olmayanlar

- doğrulanamadı: Son tarih. Metin yalnız "zeitnah" der (Abs. 5). Hiçbir kural tarih taşımaz.
- doğrulanamadı: Eğri adları. Metin "elliptische Kurven mit einer Schlüssellänge von 256 Bit" der. Hangi eğrilerin bu olduğu, eğrinin adındaki 256 sayısından okunur (P-256, secp256r1, prime256v1, secp256k1, brainpoolP256r1/t1; ayrıca CycloneDX listesindeki FRP256v1, ansip256k1, gost 2012-256, oakley 256-bit vb.). P-256 = secp256r1 = prime256v1 eşitliği metin dışı bilgidir.
- doğrulanamadı: Curve25519 (X25519, Ed25519) notun kapsamında mı. Metin onu anmaz; alanın 255 bit olması metin dışı bilgidir. Bu yüzden BSI'ye atfedilmeyen `info` bulgusu verilir. Abs. 5'in genel cümlesi (klasik asimetrik anahtar boylarını artırma) eğri adı vermeden geçerlidir.
- doğrulanamadı: 256 bitten kısa eğriler (P-224 vb.) ile 256 ve 384 bit arasındaki eğriler (brainpoolP320r1, B-283 vb.). Metin bunlar için bir şey söylemez; bulgu yok. "mindestens 384 Bit" yalnız 256 bitlik eğrilerin yerine geçecek eğri için yazılmıştır.
- doğrulanamadı: 384 bitlik eğrilerin yeterliliği. Abs. 1, sonuçlar doğrulanırsa 256 **ve** 384 bit eğrilerin 120 bitin altına inebileceğini söyler; Abs. 5 yine de "en az 384 bit" önerir. 384 bitlik eğriye bulgu verilmez.
- doğrulanamadı: RSA ve DH için somut boy. Metin yalnız TR-02102-1 önerileri içinde "die jeweils größte praktikable Schlüssellänge" der (Abs. 5).
- doğrulanamadı: Hibrit düzeneklerdeki klasik 256-bit bileşen (ör. SecP256r1MLKEM768). Metin bundan söz etmez; hibrit ve saf PQ varlık bulgu almaz.

## Yorumlar

- yorum: Sürüm (2026-12-18) sayfanın `og:updated_time` değeridir; bölümün kendisi tarih taşımaz. `data.json` içindeki `published` da bu tarihtir.
- yorum: Tüm dereceler pqtrail kararıdır. `low` seçildi, çünkü metin ihtiyati bir öneridir ve akut tehlike görmez (Abs. 2). `none` için `info` da pqtrail kararıdır.
- yorum: Adı boy belirtmeyen eğriler (SM2, Pallas, wtls12 vb.) ve adındaki sayı alan boyu olan eşleme eğrileri (BLS, BN) BSI-ECC-CURVE-UNKNOWN alır.
- yorum: Alanları çelişen varlık (ör. adı ECDH-P-256, ailesi ML-KEM) klasik sayılır ve bulgu alır.

## Kodlanmayanlar ve sınırlar

- kodlanmadı: Kripto envanteri, risk değerlendirmesi ve önceliklendirme önerisi (Abs. 4) ile önceden dağıtılmış simetrik anahtarlar (Abs. 6). Tek varlıktan ölçülemez. "Risikobasiert" önceliklendirme yalnız mesajda anılır; kritiklik dereceyi yükseltmez.
- kodlanmadı: Aynı sayfanın TR-02102-2 bölümündeki TLS 1.3 notu (RFC 10024 grupları, X25519MLKEM768). ECC notunun parçası değildir.
- sınır: TLS grupları yalnız CBOM'da ayrı algoritma varlığı olarak durduğunda görülür (pqtrail tarayıcıları böyle yazar). TLS protokol varlığı grup listesi taşımaz; `TLS_ECDHE_*` takımı bir eğri kullanıldığını gösterir ama hangisi olduğunu söylemez. Protokol varlığı bu pakette bulgu almaz.
- sınır: Sertifikanın imza algoritması varlığı yayıncının eğrisini göstermez (`X.509 ECDSA-SHA-256`), bu yüzden CURVE-UNKNOWN alır. Sertifikadaki açık anahtar kendi algoritma varlığında değerlendirilir.
- sınır: UNRESOLVED varlıklar bulgu almaz; bunları profildeki diğer paketler raporlar.
- sınır: JWA kısaltmaları (`ES256`) ve OID'ler eğriye çevrilmez. `pqtrail scan --import` bilinen JWA adlarını eğri adına çevirir; çevrilmemiş bir ad bu pakette görünmez.
- sınır: Sertifika ve anahtar varlıklarının adı serbest metindir ve lehte yorumlanmaz: adında hem PQ hem klasik 256-bit eğri geçen bileşik bir sertifika BSI-ECC-256 alabilir.
