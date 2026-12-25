# Doğrulanamayan / yorum gerektiren noktalar (WP4)

Ana ajan bu satırları `docs/decisions.md` dosyasına taşır. Sayfa numaraları İngilizce PDF'e (BSI-TR-02102-1-en.pdf) göredir; Almanca baskıda sayfalar farklıdır (ör. 2.1 Bölümü: en s. 28, de s. 30–31; klasik imzalar için 2035 cümlesi de s. 31), bölüm numaraları aynıdır.

- doğrulanamadı: MD5 TR-02102-1 metninde adıyla geçmiyor. Kural (TR02102-1-MD5, critical) Bölüm 1.1 (s. 19, hash çıktısı en az 240 bit) ve Tablo 4.1'de (s. 47) yer almamasına dayanıyor; "critical" derecesi pqtrail kararıdır.
- doğrulanamadı: 3DES/DES metinde adıyla geçmiyor. Kural (TR02102-1-DES, high) Bölüm 3.1'e (s. 40–41: blok boyu en az 128 bit, AES dışında blok şifre önerilmez) dayanıyor; 64 bit blok boyu TR dışı bilgidir.
- doğrulanamadı: RC4 metinde adıyla geçmiyor. Kural (TR02102-1-RC4, critical) Bölüm 3.2'ye (s. 44: "no dedicated stream ciphers are recommended") dayanıyor; "critical" derecesi pqtrail kararıdır.
- doğrulanamadı: SHA-1 için TR yalnız "asla güvenli kriptografik hash olarak kullanılmamalı" diyor (Remark 4.2, s. 47); imzada SHA-1 için ayrı bir eşik/tarih yok. SHA-1 içeren imza adları (ör. RSASSA-PKCS1-SHA-1) aynı kurala bağlandı.
- doğrulanamadı: EdDSA (Ed25519/Ed448), X25519/X448 ve NIST eğrileri (P-256 vb.) TR'de önerilen listelerde yok (Tablo 5.3 s. 51, Tablo B.3 s. 75 yalnız brainpoolP256r1/P320r1/P384r1/P512r1). TR bunları yasaklamıyor (Bölüm 1.1 s. 18: listelenmeyen mekanizmalar da yeterli olabilir). Bu yüzden "low" bilgi bulgusu (TR02102-1-EC-PARAMS, TR02102-1-EDDSA-NOT-LISTED) verildi; ayrıca klasik geçiş tarihleri (2031/2035) bunlara da uygulandı, çünkü Bölüm 2.1 tarihleri genel olarak "klasik" mekanizmalar için koyuyor.
- yorum: "until 2029" / "until 2031" / "until 2035" ilgili yılın sonu (YYYY-12-31) olarak kodlandı. 2031 ve 2035 için metin açıkça "until the end of" diyor (2.1, s. 28; 2.3, s. 30); DSA için TR-02102-1 yalnız "until 2029" yazıyor (aşağıdaki DSA maddesi).
- **yorum, DSA son tarihi (2026-01.1'de değişti):** Remark 5.5 (s. 53), Tablo 5.3 dipnotu (s. 51) ve Tablo 1.1 dipnotu (s. 18) "only recommended until 2029" der. Bölüm 1'in sürüm geçmişi (2024-01, s. 2) ise "discontinuation of DSA recommendation **from** 2029" der; Almancası "Abkündigung der Empfehlung von DSA **ab** 2029" (de s. 2). TR-02102-1 yılın hangi ucunu kastettiğini söylemez. TR-02102-2 (2026-01) söyler: yıl "until the end of the year stated" demektir (3.1.1, s. 6), belge geçmişi (2024-01, s. 2) "from the end of 2029" der, Tablo 7 (s. 10) ve Tablo 14 (s. 15) DSA için 2029 verir. Bu yüzden **2029-12-31** kodlandı. 2026-01 sürümü erken okumayı (2028-12-31) uyguluyordu. BSI bu okumayı doğrulamadı; TR-02102-2'nin tanımı kendi metni içindir, Bölüm 1'e uygulanması pqtrail kararıdır.
- yorum: Almanca metin klasik imzalar için "voraussichtlich nur bis Ende 2035" (tahmini) diyor; İngilizce metin "only recommended until the end of 2035". Kural son tarihi 2035-12-31 olarak alıyor.
- yorum: RSA < 3000 bit için TR'de yürürlükte bir geçiş kuralı yok; ≥ 2000 bit RSA uyumluluğu sürüm geçmişine göre (2020-01, s. 2) 2023 sonunda bitti. Bu yüzden RSA < 3000 anında "high" bulgu.
- yorum: Kullanımı belirsiz RSA (ör. yalnız anahtar üretimi, `RSA-2048`) anahtar değişimi/şifreleme sayılıp 2031 son tarihine bağlandı (daha erken tarih, muhafazakâr seçim). Bulgu mesajı bunu ve 5.3.1'i (s. 52: 2031 sınırı yalnız anahtar değişimi için, RSA imzaları 2035'e kadar) söyler.
- yorum: Hibrit tespiti ada dayanır (ör. `X25519MLKEM768`), ama adın tamamı bilinen bir PQ + klasik birleşimi olmalı ve aile, eğri ve primitive buna uymalıdır; aksi hâlde varlık klasik sayılır ve CONFLICT alır. Ad PQ bileşenini içermiyorsa klasik kullanım "tek başına" sayılır. Tanınmayan yeni hibrit adları bu yüzden "değerlendirilemedi" görünür. Statik analiz hibritleştirmeyi (KDF ile birleştirme) doğrulayamaz.
- giderildi (15.12.2026): `protection_need` artık `policy.EvaluateWith` ile geçiriliyor ve sonuçta (`protectionNeed`) kayıtlı; CLI `--protection-need very-high`.
- kapsam dışı: Statik IV (TR02102-1-STATIC-IV) yalnız CBOM `pqtrail:staticIV=true` özelliğini taşıdığında tetiklenir; JS/TS tarayıcısı F1'de bu özelliği üretmiyor, yani kural şu an hiç tetiklenmez.
- kapsam dışı: Eşleşmeyen çözülmüş varlıklar TR02102-1-NOT-COVERED (low) alır; UNRESOLVED varlıklar TR02102-1-UNRESOLVED (medium) alır. Bunların kaynağı BSI değil, pqtrail ölçüm sınırıdır.

- eklendi (review-F1 O5/D6): TR02102-1-HMAC-MD5 (high, Tablo 5.1 s. 50), TR02102-1-KEYLEN-UNKNOWN (medium; RSA/DH/DSA anahtar boyu statik belirlenemedi), TR02102-1-DSA-KEYLEN (high, §5.3.2 s. 53: p ≥ 3000 bit). MD5 kuralı artık HMAC-MD5'i kapsamıyor.

## F2-1 genişletmesi

### TR'de eşik olmayan konular (kural yazılmadı)

- doğrulanamadı: PBKDF2, scrypt ve bcrypt TR metninde adıyla geçmiyor; yineleme sayısı, maliyet ve bellek eşiği yok. TR yalnız donanımda hesaplanan MAC'i ve Argon2id'yi öneriyor (B.1.2, s. 74). TR02102-1-PBKDF bu yokluğa dayanır.
- doğrulanamadı: Argon2id parametreleri için sayı yok ("should be discussed with an expert", s. 74). Argon2i/Argon2d adıyla geçmiyor; TR02102-1-ARGON2-VARIANT (low) yalnız Argon2id'nin önerilmesine dayanır.
- doğrulanamadı: CCM için nonce uzunluğu belirtilmiyor (3.1.2, s. 42); kural yok.
- doğrulanamadı: XMSS ve LMS/HSS için TR "all parameter sets according to [105]" diyor (Tablo 5.8, s. 56) ve kümeleri saymıyor. [105] (NIST SP 800-208) depoda olmadığından kümeler denetlenmiyor.
- doğrulanamadı: HQC parametre adları (HQC-128/192/256, HQC-1/3/5) metinde yok, yalnız "Categories 3 and 5" geçiyor (2.4.4, s. 39). HQC-128 ve HQC-1'in kategori 1 sayılması TR dışı bilgidir. FrodoKEM-640 da adıyla geçmiyor; kural Tablo 2.5'te (s. 38) yer almamasına dayanır.
- doğrulanamadı: Tarayıcının gördüğü platform üreteçlerinin (`randomBytes`, `getRandomValues`) işlevsellik sınıfı. TR yalnız Linux `/dev/random` için genel uygunluk söylüyor (Remark 8.1, s. 68), Windows için ayrıca değerlendirilmiş bir işlev olmadığını belirtiyor. CSPRNG bu yüzden TR02102-1-RNG-UNSPECIFIED (low) alır.

### Yorumlar

- yorum: HMAC etiketi için metin iki değer veriyor: genel olarak ≥ 96 bit (5.2, s. 50), Tablo 5.2'de HMAC için ≥ 128 bit. Katı olan 128 kodlandı; 96–127 bit arası HMAC etiketleri de bulgu alır.
- **dil farkı, HMAC kısaltması:** Almanca (5.2, de s. 54) "sollte die Tag-Länge höchstens auf die Hälfte der Ausgabelänge der Hashfunktion gekürzt werden" etiket için alt sınır verir (en az yarı). İngilizce (s. 50) "truncated to no more than half the output length" üst sınır gibi de okunabilir. Almanca okuma kodlandı: yarıdan kısa etiket HMAC-TRUNCATION (low) alır, ör. HMAC-SHA-512-128. Tablo 5.2'deki ≥ 128 bit ayrıca geçerlidir.
- yorum: KMAC varyantı belirsizse KMAC128 alt sınırı (128 bit) uygulanır.
- yorum: HKDF yalnız HMAC kullandığından SHA-1/MD5/Tablo 4.1 dışı hash için HMAC kuralları uygulanır. F1'de HKDF-SHA-1 `SHA1` (critical) alıyordu; artık `SHA1-HMAC` (medium).
- yorum: AES-KW/KWP, F1'de `MODE` (medium) alıyordu; TR bunları öneriyor (3.3, s. 45), artık `KEYWRAP` (info). AES-CMAC/GMAC da artık şifreleme modu sayılmıyor.
- yorum: Addaki GCM/CCM sonrası sayı ≤ 16 ise bayt (CCM-8 = 64 bit), büyükse bit sayılır.
- yorum: Hash'i belirlenemeyen HMAC/HKDF, F1'de "uygun" (info) görünüyordu; artık HMAC-HASH-UNKNOWN (low). Parametresi belirsiz PQ varlıkları da "uygun" değil PQ-PARAM-UNKNOWN (medium) alır.
- yorum: Dolgusuz RSA (`RSA-PADDING`, high) Tablo 2.4 (s. 33) ve Tablo 5.4'e (s. 52) dayanır; derece pqtrail kararıdır. DS 2 / DS 3 (ISO 9796-2) için "uygun" kuralı yok, imza dolgusu belirsiz sayılır.
- yorum: PTG.2 belirli uygulamalar için yeterli (s. 63), doğrudan genel kullanımı önerilmiyor (s. 64). DRG.2 tanımlı ama öneriler arasında yok. İkisi de RNG-CLASS (medium) alır.
- yorum: `info` ve `low` / `medium` dereceleri yeni kurallarda da pqtrail kararıdır; TR derece vermez.

### Denetlenemeyenler

- Hibrit tespiti yalnız addan yapılır. CatKDF/KeyCombine kullanımı, klasik bileşenin eğrisi/anahtar boyu ve aynı dosyada ayrı varlıklar olarak duran X25519 + ML-KEM birleşimi görülmez. Tek başına ML-KEM için ayrı bulgu yok; uyarı MLKEM mesajındadır (mevcut test tek bulgu bekliyor).
- ML-DSA/SLH-DSA "hedged" varyantı (Tablo 5.6, 5.7, s. 55) CBOM'da görünmez; yalnız mesajda belirtilir.
- **q ≥ 250 bit (DH, DSA):** DH için 2.3.5 (s. 36) "q := ord(g) ≥ 2^250" der. DSA için koşul yalnız Almanca metinde var (5.3.2, de s. 58: "die Länge der Primzahl q sollte mindestens 250 Bits betragen"); İngilizce s. 53 yalnız p'yi sayar. Hiçbir CBOM alanı q'yu taşımadığı için denetlenemiyor; DH ve DSA varlıkları SUBGROUP-UNKNOWN (low) alır.
- Etiket/IV uzunluğu bilinmeyen AES-GCM/CCM için "belirlenemedi" bulgusu yok (mevcut `test_aes_positive` AES-256-GCM için tek bulgu bekliyor).
- giderildi (16.12.2026): Eğrisi ya da mertebesi belirlenemeyen ECDSA/ECDH/ECIES artık EC-CURVE-UNKNOWN (medium) alır.
- ECIES'in simetrik şifresi, MAC'i ve KDF'si tek varlıktan görülmez. DLIES (2.3.3) ve Two-Step KDF (Tablo B.1) için kural yok, NOT-COVERED alır.

### Hiçbir tarayıcının üretmediği alanlar

Aşağıdaki kurallar testlerle doğrulandı, ancak JS/TS tarayıcısı bu alanları üretmediği için bugün kendi CBOM'larımızda tetiklenmez (addan okunabilen durumlar hariç):

| Alan | Birim / değer | Kurallar |
|---|---|---|
| `pqtrail:tagLength` | bit | MAC-TAGLEN, AEAD-TAGLEN |
| `pqtrail:ivLength` | bit | GCM-IVLEN |
| `pqtrail:keySize` (MAC varlığında) | bit | MAC-KEYLEN (tarayıcı bu alanı yalnız RSA/DH/DSA için yazar) |
| `pqtrail:rngClass` | `DRG.3` vb. | RNG, RNG-CLASS |
| `pqtrail:staticIV` | `true` | STATIC-IV |
| `padding=raw`, dolgusuz `primitive=signature` RSA | | RSA-PADDING, RSA-SIG-PADDING-UNKNOWN |

Tarayıcı ECIES, KMAC, CMAC, ML-KEM, ML-DSA, SLH-DSA, FrodoKEM, HQC, McEliece, XMSS ve LMS için de adlandırılmış varlık üretmez; bu kurallar başka araçların CBOM'ları içindir.

## review-F2-B düzeltmeleri (16.12.2026)

- yorum: Tüm önem dereceleri pqtrail kararıdır. "critical", "high" vb. BSI'ye atfedilemez.
- doğrulanamadı: Blowfish, RC2, IDEA, CAST5, Skipjack, KASUMI, MISTY1, XTEA ve GOST 28147'nin 64 bit bloklu olması TR dışı bilgidir (RC5 değişkendir, 64 sayıldı). TR yalnız koşulu verir: 1.1 (s. 19) "does not recommend block ciphers that have a block width of less than 128 bits", 3.1 (s. 41) "does not recommend any other block ciphers besides AES".
- doğrulanamadı: MD2, MD4, RIPEMD, Whirlpool, BLAKE2 ve SM3 TR'de adıyla geçmiyor. Kural Tablo 4.1'de (s. 47) yer almamalarına ve 240 bit alt sınırına (s. 19) dayanır; MD2/MD4'ün 128 bit çıktısı TR dışı bilgidir.
- yorum: Eğri mertebesi eğri adındaki alan boyundan okunur (ör. `sect163k1` → 163). Mertebe bundan en çok bir bit uzun, kofaktör yüzünden daha kısa olabilir; bilinen standart eğrilerde bu, 250 bit kararını değiştirmez. Boyu addan okunamayan eğriler (GOST, BLS, Oakley, WTLS…) EC-CURVE-UNKNOWN alır.
- yorum: NIST, SECG ve X9.62 adlarının aynı eğriyi göstermesi (P-256 = secp256r1 = prime256v1, B-163 = sect163r2 vb.) TR dışı bilgidir.
- yorum: CMAC/GMAC için blok şifre koşulu 5.2'dedir (s. 49). Şifre adı geçmiyorsa MAC-CIPHER-UNKNOWN (low).
- yorum: `cipher-HMAC-hash` bileşik adlarında (OpenSSL) şifre ve MAC ayrı değerlendirilir; `pqtrail:keySize` hangi anahtarı gösterdiği belli olmadığı için MAC anahtar boyu sayılmaz.
- yorum: `AES-128-CCM` gibi bilinen mod alanı `other` ile gelirse CONFLICT yazılır. `other` yalnız şemada karşılığı olmayan modlarla (GCM-SIV, XTS, KW) ve HMAC bileşikleriyle uyumludur.
- kapsam dışı: ElGamal, MQV, X3DH ve BLS TR'nin tablolarında yok; eğri alanı taşımıyorlarsa NOT-COVERED alırlar. BaFin ve NIS CG paketleri bunları klasik (savunmasız) sayar.
- sınır: `bom-ref` taşımayan özdeş varlıklar tek bulguya iner (review B21). pqtrail'in kendi CBOM'larında `bom-ref` her zaman vardır.

## F3-5: protokol, sertifika, anahtar dosyası

- bu pakette değil: TLS sürümü, şifre takımı ve grup kuralları `policy/tr-02102-2` içindedir (TR-02102-1 Bölüm 1, s. 18). Protokol varlığı burada yalnız `TLS-SCOPE` (info) alır.
- kodlanmadı: sertifika geçerlilik süresi ve süresi dolmuş sertifika. TR yalnız "limited validity period" der (PKI, s. 27), sayısal eşik vermez.
- kodlanmadı: RSA dışındaki özel anahtarların saklanması; s. 32 cümlesi RSA bölümündedir. Şifreli kapların (PKCS#12, JKS) koruma parametreleri için kap düzeyinde kural yoktur.
- yorum: PRIVATE-KEY-STORAGE "and/or encrypted" cümlesinden türetilmiştir; korumalı ortam taramadan görülemediği için derecesi low.

## 2026-01.2: CBOMkit PR #467 incelemesi

Bu maddeler sınıflandırma kararlarıdır; hiçbiri BSI ifadesi değildir.

- sınır, OID tablosu: Yalnız `internal/discover/keyfiles/oids.go` içindeki OID'ler (kaynakları orada) kullanılır: ML-KEM, ML-DSA, SLH-DSA (ön hash'li türler dahil) ve HSS/LMS. XMSS, FrodoKEM, Classic McEliece, HQC, FN-DSA ve bileşik (hibrit) algoritmaların OID'leri tabloda yoktur; bilinmeyen OID gibi çelişki sayılmazlar.
- yorum, OID dalları: Klasik OID'ler dal olarak eşleşir (PKCS#1, PKCS#3, X9.57, X9.62, X9.42, SEC, Brainpool, AES, NIST hash dalı, PKCS#5…). Bir dal, altında PQ OID bilinmiyorsa listelendi. NIST imza dalı karışık olduğu için yalnız 1–16 klasik sayılır. Dalın kendisi (ör. `2.16.840.1.101.3.4.4`) bir algoritma söylemez.
- sınır, OID karşılaştırması: Klasik asimetrik adlar (RSA, ECDSA…) OID ile karşılaştırılmaz; bu varlıklar zaten klasik bulgu alır.
- yorum: Ön hash'li OID, ön hash'siz adla çelişki sayılmaz (`ML-DSA-65` + id-hash-ml-dsa-65); varlık PQ-PREHASH alır.
- yorum, hibrit parçaları: Curve25519 ve Curve448 adları anahtar anlaşması sayılır, imza için Ed25519/Ed448 beklenir. Yalın RSA, RSA-PKCS1 ve yalın NIST/SEC/Brainpool eğrileri iki işe de uyar, çünkü ad işi söylemez.
- yorum: `other`, `unknown`, `combiner` ve boş primitive hiçbir işi söylemez, çelişki sayılmaz. MAC'te `signature` da kabul edilir (bazı araçlar HS256 için böyle yazar).
- yorum: SLH-DSA adında ya da parametresinde eksiz `SHAKE256` hash fonksiyonu olarak okunur ve küme söylemez; `SHAKE128` ise zayıf okuma olarak 128 sayılır.
- yorum, AES boyu: Tablo 3.1 (s. 40) AES-128, AES-192 ve AES-256'yı sayar; başka boy CONFLICT alır, ayrı kural yazılmadı. Moddan sonraki 192/256 anahtar boyudur; daha küçük sayılar etiket, segment ya da sayaç uzunluğu olabileceği için (CBC ve ECB dışında) sayılmaz: `AES-GCM-128` + 256 çelişki değildir.
- yorum: XTS ve SIV iki anahtar kullanır; `pqtrail:keySize` ve XTS/SIV'den sonraki sayı tek ya da çift uzunluk olabilir (AES-256-XTS için 256 ve 512 uyumludur).
- yorum: Şifre + HMAC bileşiğinde `pqtrail:keySize` AES boyu olarak da sayılmaz.
- sınır: ML-KEM/ML-DSA/SLH-DSA/FrodoKEM/McEliece dışındaki PQ şemalarında (Kyber, Dilithium, Falcon, NTRU, HQC) ad ile parametre karşılaştırılmaz; bunlar NOT-COVERED ya da HQC bulgusu alır, yalnız "uygun" bulgu almaz.
- sınır: `nistQuantumSecurityLevel`, `classicalSecurityLevel` ve `cryptoFunctions` alanları karşılaştırılmaz.
