# Held-out JS/TS korpusu 4

## Amaç

`corpus/jsts` örneklerini tarayıcının yazarı okudu; oradaki precision/recall bu yüzden örneklem içidir. Bu klasör, tarayıcı yazarının görmediği 30 örnekle ayrı bir ölçüm sağlar. Örnekler tek API çağrısı değil, küçük uygulama parçalarıdır: birden çok dosya, config sabitleri, WebCrypto, JOSE/JWT, forge, bcrypt, sodium/nacl, TLS yapılandırması, yardımcı üzerinden gelen kütüphane, çözülemeyen argümanlar ve yanlış-pozitif tuzakları.

## Körlük kuralı

- Bu kümeyi yazan ajan `scanners/jsts` altındaki hiçbir dosyayı (kaynak, test, dist, package.json) okumadı veya çalıştırmadı, `make corpus` koşmadı, tarayıcı çıktısı görmedi.
- Tarayıcıyı değiştiren kişi veya ajan bu klasörü okumamalıdır. Bir örnek tarayıcıyı düzeltmek için incelendiyse artık held-out değildir: `corpus/jsts`'e taşınmalı ve yerine yenisi yazılmalıdır.
- Beklenen dosyalar tarayıcı çıktısına bakılarak değiştirilmez. Yalnız kaynak koda veya sözleşmeye göre gösterilebilen bir etiket hatası düzeltilir ve aşağıya gerekçesiyle yazılır.

Etiket düzeltmeleri:
- 008: satır 9 `encrypt` AES-256-GCM olarak etiketlenmişti. 11.3 proje fonksiyonunun döndürdüğü anahtarın uzunluğunu bilinmez sayar; ad AES-GCM olur. `importKey` AES-256-GCM kalır. Occurrence toplamı 78 olarak kalır.

## Biçim ve etiketleme

Yerleşim, konum kuralları, adlar ve alanlar `corpus/jsts/CONVENTIONS.md` ve `docs/plan/F1.md` S1/S2 ile aynıdır. Beklenen sonuçlar kaynak koddan elle belirlendi (çağrı, ad, API). `corpus/jsts/tools/check-expected.mjs` `corpus/jsts` ağacına sabitlenmiş olduğu için değiştirilmedi; mekanik denetim `/tmp` altında tek seferlik bir node betiğiyle yapıldı (JSON, specVersion 1.7, occurrence satırı/sütunu, sembol). Her örneğin `README.md` dosyasında `Category:` satırı vardır.

| Kategori | Örnekler | Örnek | Occurrence | Unresolved | Kapsam |
|---|---|---|---|---|---|
| node-crypto | 001–006 | 6 | 19 | 0 | webhook HMAC (çok dosya), AES-GCM yedek, RSA/ECDSA kimlik, parola KDF, ECDH/DH kanal, aynı fonksiyonda Ed25519 imza |
| webcrypto | 007–009 | 3 | 8 | 0 | tarayıcı özet, AES-GCM: importKey bilinen uzunluk, dönen/parametre anahtar aile adı, ECDSA-P-384 ve PBKDF2 |
| jose | 010 | 1 | 3 | 0 | çok satırlı SignJWT ES384, jwtVerify algorithms listesi |
| jsonwebtoken | 011 | 1 | 4 | 0 | varsayılan HS256, PS256, algorithms listesi |
| node-forge | 012 | 1 | 5 | 0 | SHA-256, RSA-2048, CSPRNG, AES-CBC anahtar uzunluğu |
| bcrypt | 013 | 1 | 3 | 0 | kayıt ve giriş |
| unresolved | 014–016 | 3 | 6 | 4 | ortam değişkeni, fonksiyon parametresi, üçlü koşul, algorithms'siz jwt.verify |
| false-positive | 017–020 | 4 | 0 | 0 | yorum/string, yerel benzer modül, gölgelenen crypto, yalnız tip |
| sodium | 021–023 | 3 | 13 | 0 | libsodium-wrappers, sodium-native, tweetnacl (`auth`, `scalarMult.base`, `box`, BLAKE2b-256/512) |
| tls | 024–028 | 5 | 13 | 1 | createServer/connect/https, başka dosyadaki seçenek, atama, dönen seçenek, secureOptions, env ciphers, http tuzağı |
| mixed | 029–030 | 2 | 4 | 0 | 11.2 yardımcı forge, 12.3 `import().then` |

Occurrence sayıları beklenen CBOM'lardaki `evidence.occurrences` toplamıdır (78). 010'daki `jwtVerify` ve 011'deki `jwt.verify` algorithms listesi birden çok occurrence verir. 021 ve 023'teki `box` çağrıları X25519 ve XSalsa20-Poly1305 olarak iki occurrence verir.

## Sözleşmede açık kalan noktalar

Sözleşmenin sustuğu yerde beklenti kodun anlamından türetildi. Bu örneklerin README'sinde `Contract gap:` satırı vardır; buradaki bir uyumsuzluk tarayıcı hatası da, sözleşme boşluğu da olabilir.

- 021: 10.3 `box` der; bu örnek libsodium `crypto_box_easy` kullanır ve `box` ile aynı iki algoritmayı bekler.

Sözleşmenin açıkça karara bağladığı yerlerde (fonksiyon parametresi, koşullu ifade, ortam değişkeni geri dönüş değeri, algorithms'siz JWT doğrulama) sözleşmeye uyuldu: UNRESOLVED.

## Sınırlar

- Bu kümenin yazarı, tarayıcının yazarıyla aynı model ailesindendir. Küme held-out'tur ama tam bağımsız değildir: aynı alışkanlıklar ve aynı kör noktalar iki tarafta da bulunabilir. Buradan çıkan oran, gerçek projelerdeki başarının kanıtı değildir.
- Yazar `corpus/jsts/CONVENTIONS.md` dosyasını ve biçim için birkaç mevcut `expected.cbom.json` dosyasını okudu; örnek seçimi bundan etkilenmiş olabilir. Mevcut örnek kaynakları kopyalanmadı.
- Kod gerçekçi yazılmıştır ama gerçek depolardan alınmamıştır; kategori dağılımı gerçek kullanım sıklığını yansıtmaz.
- Küme küçüktür; kategori başına oranlar az sayıda occurrence'a dayanır.
- Gerçek anahtar veya sır yoktur.
- Mekanik denetim tarayıcı çalıştırmadan yapıldı; `scanners/jsts` okunmadı.
