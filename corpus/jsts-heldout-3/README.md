# Held-out JS/TS korpusu 3

## Amaç

`corpus/jsts` örneklerini tarayıcının yazarı okudu; oradaki precision/recall bu yüzden örneklem içidir. Bu klasör, tarayıcı yazarının görmediği 24 örnekle ayrı bir ölçüm sağlar. Örnekler tek API çağrısı değil, küçük uygulama parçalarıdır: birden çok dosya, config sabitleri, tarayıcı/worker parçaları, kütüphane çağrıları, çözülemeyen argümanlar ve yanlış-pozitif tuzakları.

## Körlük kuralı

- Bu kümeyi yazan ajan `scanners/jsts` altındaki hiçbir dosyayı (kaynak, test, dist, package.json) okumadı veya çalıştırmadı, `make corpus` koşmadı, tarayıcı çıktısı görmedi.
- Tarayıcıyı değiştiren kişi veya ajan bu klasörü okumamalıdır. Bir örnek tarayıcıyı düzeltmek için incelendiyse artık held-out değildir: `corpus/jsts`'e taşınmalı ve yerine yenisi yazılmalıdır.
- Beklenen dosyalar tarayıcı çıktısına bakılarak değiştirilmez. Yalnız kaynak koda veya sözleşmeye göre gösterilebilen bir etiket hatası düzeltilir ve aşağıya gerekçesiyle yazılır.

Etiket düzeltmeleri: yok.

## Biçim ve etiketleme

Yerleşim, konum kuralları, adlar ve alanlar `corpus/jsts/CONVENTIONS.md` ve `docs/plan/F1.md` S1/S2 ile aynıdır. Beklenen sonuçlar kaynak koddan elle belirlendi (çağrı, ad, API). `corpus/jsts/tools/check-expected.mjs` `corpus/jsts` ağacına sabitlenmiş olduğu için değiştirilmedi; mekanik denetim `/tmp` altında tek seferlik bir node betiğiyle yapıldı (JSON, specVersion 1.7, occurrence satırı/sütunu, sembol). Her örneğin `README.md` dosyasında `Category:` satırı vardır.

| Kategori | Örnekler | Örnek | Occurrence | Unresolved | Kapsam |
|---|---|---|---|---|---|
| node-crypto | 001–006 | 6 | 13 | 0 | fatura özeti, webhook HMAC (çok dosya), yedek AES-GCM, sürüm imzası (çok dosya), parola KDF, anahtar üretimi |
| webcrypto | 007–010 | 4 | 11 | 0 | tarayıcı giriş özeti, worker AES-GCM, edge PBKDF2 deriveKey, cihaz ECDSA |
| jose | 011 | 1 | 2 | 0 | erişim jetonu ES256, çok satırlı SignJWT |
| jsonwebtoken | 012 | 1 | 3 | 0 | varsayılan HS256, PS256, algorithms listesi |
| node-forge | 013 | 1 | 2 | 0 | SHA-256 parmak izi, RSA-2048 |
| bcrypt | 014 | 1 | 2 | 0 | kayıt ve giriş |
| unresolved | 015–017 | 3 | 3 | 3 | ortam değişkeni, fonksiyon parametresi, üçlü koşul |
| false-positive | 018–021 | 4 | 0 | 0 | yorum, string, yerel benzer modül, gölgelenen crypto |
| mixed | 022–024 | 3 | 4 | 0 | üretim+test, forge factory, node:crypto yeniden ihracı |

Occurrence sayıları beklenen CBOM'lardaki `evidence.occurrences` toplamıdır (40). 009'daki `deriveKey` iki occurrence verir.

## Sözleşmede açık kalan noktalar

Sözleşmenin sustuğu yerde beklenti kodun anlamından türetildi. Bu örneklerin README'sinde `Contract gap:` satırı vardır; buradaki bir uyumsuzluk tarayıcı hatası da, sözleşme boşluğu da olabilir.

- 009: `deriveKey` ile üretilen ve uzunluğu 256 olan anahtarla `decrypt` çağrısı AES-256-GCM sayıldı. 11.3 `deriveKey` uzunluğunu kaynak olarak sayar; bağlamanın her yolunu tek tek yazmaz.

Sözleşmenin açıkça karara bağladığı yerlerde (fonksiyon parametresi, koşullu ifade, ortam değişkeni geri dönüş değeri) sözleşmeye uyuldu: UNRESOLVED.

## Sınırlar

- Bu kümenin yazarı, tarayıcının yazarıyla aynı model ailesindendir. Küme held-out'tur ama tam bağımsız değildir: aynı alışkanlıklar ve aynı kör noktalar iki tarafta da bulunabilir. Buradan çıkan oran, gerçek projelerdeki başarının kanıtı değildir.
- Yazar `corpus/jsts/CONVENTIONS.md` dosyasını ve 8 mevcut örneği biçimi öğrenmek için okudu; örnek seçimi bundan etkilenmiş olabilir.
- Kod gerçekçi yazılmıştır ama gerçek depolardan alınmamıştır; kategori dağılımı gerçek kullanım sıklığını yansıtmaz.
- Küme küçüktür; kategori başına oranlar az sayıda occurrence'a dayanır.
- Gerçek anahtar veya sır yoktur.
- Mekanik denetim tarayıcı çalıştırmadan yapıldı; `scanners/jsts` okunmadı.
