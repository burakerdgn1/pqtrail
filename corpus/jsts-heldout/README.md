# Held-out JS/TS korpusu (O6)

## Amaç

`corpus/jsts` örneklerini tarayıcının yazarı okudu; oradaki precision/recall bu yüzden örneklem içidir. Bu klasör, tarayıcı yazarının görmediği 58 örnekle (186 beklenen occurrence) ayrı bir ölçüm sağlar. Örnekler tek API çağrısı değil, küçük uygulama parçalarıdır: birden çok dosya, sınıflar, sarmalayıcılar, config nesneleri, barrel dosyaları, CJS/ESM karışımı.

## Körlük kuralı

- Bu kümeyi yazan ajan `scanners/jsts` altındaki hiçbir dosyayı (kaynak, test, dist) okumadı veya çalıştırmadı, `make corpus` koşmadı, tarayıcı çıktısı görmedi.
- Tarayıcıyı değiştiren kişi veya ajan bu klasörü okumamalıdır. Bir örnek tarayıcıyı düzeltmek için incelendiyse artık held-out değildir: `corpus/jsts`'e taşınmalı ve yerine yenisi yazılmalıdır.
- Beklenen dosyalar tarayıcı çıktısına bakılarak değiştirilmez. Yalnız kaynak koda veya sözleşmeye göre gösterilebilen bir etiket hatası düzeltilir ve aşağıya gerekçesiyle yazılır.

Etiket düzeltmeleri: yok.

## Biçim ve etiketleme

Yerleşim, konum kuralları, adlar ve alanlar `corpus/jsts/CONVENTIONS.md` ve `docs/plan/F1.md` S1/S2 ile aynıdır. Beklenen sonuçlar kaynak koddan elle belirlendi (çağrı, ad, API); JSON iskeleti ve satır/sütun sayıları bu elle yazılmış işaretlerden bir betikle üretildi ve ayrı bir betikle kaynağa karşı denetlendi. Her örneğin `README.md` dosyasında `Category:` satırı vardır.

| Kategori | Örnekler | Örnek | Occurrence | Unresolved | Kapsam |
|---|---|---|---|---|---|
| node-crypto | 001–013 | 13 | 44 | 1 | oturum belirteci, dosya kasası, webhook, parola, anahtar üretimi, enum, sınıf alanı, 3DES/MD5, dallanan çağrılar, ECDH kanalı, imzalı URL, MODP grupları |
| webcrypto | 014–020 | 7 | 33 | 0 | tarayıcı, edge worker, `webcrypto` / `subtle` dışa aktarımları, WebAuthn, React hook, RSA-OAEP zarfı |
| jsonwebtoken | 021–022 | 2 | 8 | 0 | config'ten seçenekler, varsayılan HS256, callback ve promisify |
| jose | 023–026 | 4 | 10 | 0 | OIDC, imzalı/şifreli çerez, anahtar döndürme, dinamik `import()` |
| node-forge | 027–028 | 2 | 10 | 0 | özet, HMAC, PBKDF2, RSA, AES-GCM, 3DES |
| noble | 029–034 | 6 | 30 | 0 | curves, hashes, ciphers, post-quantum (ML-KEM, ML-DSA), tek eğrili paketler, barrel |
| bcrypt | 035–036 | 2 | 5 | 0 | mongoose modeli, bağımlılık enjeksiyonu |
| constant-propagation | 037–041 | 5 | 17 | 1 | spread, `Object.freeze`, iç içe destructuring, ad alanı barrel'ı, yeniden dışa aktarılan kripto fonksiyonu, `Map` ve nesne araması |
| unresolved | 042–048 | 7 | 23 | 19 | ortam değişkeni, varsayılan parametre, constructor seçeneği, anahtara bağlı imza, algoritma kaydı, döngü, yeniden atama |
| false-positive | 049–056 | 8 | 0 | 0 | aynı adlı yerel fonksiyon/modül, yalnız tip, string, yorum, lint testi, kripto para, sahte nesne, iç gözlem |
| mixed | 057–058 | 2 | 6 | 0 | gerçek çağrı ile tuzak yan yana, üretim ve test dosyası |

## Sözleşmede açık kalan noktalar

Sözleşmenin sustuğu yerde beklenti kodun anlamından türetildi. Bu örneklerin README'sinde `Contract gap:` satırı vardır; buradaki bir uyumsuzluk tarayıcı hatası da, sözleşme boşluğu da olabilir. Ölçümü iki kümeyle (tümü ve `Contract gap` içermeyenler) vermek daha açıklayıcıdır. Bir örnekte boşluk satırı varsa içindeki her occurrence tartışmalı demek değildir.

- Tek değerli sabit sayılanlar: sınıf sabiti ve `readonly` alan (001, 007), enum üyesi (006, 025), sayı çarpımı (005), spread ve `Object.freeze` (014, 021, 037), sabit anahtarla `Map#get` (041; en tartışmalısı).
- Bağlama: `promisify` sonucu çağrıldığı yerde sayılır (004, 022, 048); kütüphanenin yerel modülden yeniden dışa aktarımı (033, 040); dinamik `import()` (026); `globalThis.crypto ?? require(...)` (020); `window.crypto` (014, 018).
- Tabloda olmayan API'ler: `getDiffieHellman` (013), JWE (024), forge `pkcs5.pbkdf2` / `hmac.start` / `random.getBytesSync` / konumsal `generateKeyPair` (027, 028), noble `hkdf` / `hmac` / `pbkdf2Async` / `scrypt` / `randomBytes` (030, 032), `@noble/ciphers` (031), `@noble/post-quantum` (032), `@noble/ed25519` ve `@noble/secp256k1` (034).
- Dosya türü: `.tsx` (018).

Sözleşmenin açıkça karara bağladığı yerlerde (fonksiyon parametresi, koşullu ifade, ortam değişkeni geri dönüş değeri, anahtara bağlı imza) sözleşmeye uyuldu: UNRESOLVED.

## Sınırlar

- Bu kümenin yazarı, tarayıcının yazarıyla aynı model ailesindendir. Küme held-out'tur ama tam bağımsız değildir: aynı alışkanlıklar ve aynı kör noktalar iki tarafta da bulunabilir. Buradan çıkan oran, gerçek projelerdeki başarının kanıtı değildir.
- Yazar `corpus/jsts/CONVENTIONS.md` dosyasını ve 10 kadar mevcut örneği biçimi öğrenmek için okudu; örnek seçimi bundan etkilenmiş olabilir.
- Kod gerçekçi yazılmıştır ama gerçek depolardan alınmamıştır; kategori dağılımı gerçek kullanım sıklığını yansıtmaz.
- Küme küçüktür; kategori başına oranlar az sayıda occurrence'a dayanır.
- Gerçek anahtar veya sır yoktur.
