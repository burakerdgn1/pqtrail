# ADR 0012: F5'te tarayıcıda imzalama yok

Durum: kabul. Tarih: 19.12.2026. Kaynak: `docs/plan/F5-brief.md` ilke 8. ADR 0009 insan imzasının istemci tarafında olduğunu söyler; bu ADR o istemciyi CLI olarak sabitler.

## Karar

1. F5 arayüzü talep, onay, iptal ve tüketimi **gösterir ve doğrular**. Özel anahtar tarayıcıya girmez; WebCrypto veya WASM ile DSSE imzası üretilmez.
2. Onaylamak için kullanıcıya kopyalanabilir `pqtrail approve …` komutu verilir. Talep ve iptal için aynı şekilde `pqtrail request` ve `pqtrail revoke` komutları gösterilir.
3. Dört göz ilerlemesi (gerekli sayı, kimlerin verdiği, bitiş, iptal) imzalı kayıtlardan okunur. Arayüz kotayı kendisi "tamam" saymaz; geçerlilik WASM veya CLI doğrulayıcısınındır.

## Gerekçe

Tarayıcıda imza, özel anahtarın XSS, eklenti veya bellek dökümüyle çıkmasına yeni bir yol açar. F4'te imza zaten CLI'dedir ve dört göz orada çalışır. F5'in işi kanıtı görünür kılmaktır.

## Reddedilen

- Tarayıcıda WebAuthn veya dosyadan anahtar yükleyerek imzalamak. Anahtar yine tarayıcı sürecine girer.
- Sunucunun kullanıcı adına imzalaması. ADR 0009 insan imzasını istemci tarafında tutar; sunucu yalnız tüketimi imzalar.
