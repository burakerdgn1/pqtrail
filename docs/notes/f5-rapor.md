# F5 raporu

Tarih: 19.12.2026. Kapsam: arayüz (`web/app`), OIDC PKCE, sekiz ekran, WASM mühür, e2e ve axe. Tarayıcı imzalamaz (ADR 0012).

## Plan §4 kabul ölçütleri

Plan satırı: "Playwright e2e: ana akış, hata durumları, klavye kullanımı, dar ve geniş ekran."

1. **Ana akış.** `make e2e` yerel Chrome ile giriş yapar, genel bakış, envanter, grafik, zaman çizelgesi, bulgular, kararlar, kanıt ve geçmiş ekranlarını açar. API'den gelen F4 paketi WASM ile doğrulanır; mühür `Verified in this browser` olur. Bulgu satırı doğrulamadan önce `Browser: not verified`, sonra `Browser: valid` yazar. Karar ekranı `pqtrail request` ve `pqtrail revoke` komutunu gösterir.
2. **Hata durumları.** Bozuk imza örneği doğrulanmış mühür yakmaz. Atla bağlantısı hash yönlendiriciyi değiştirmez; odak `#content` olur. Paket dosya girdisi görünürdür.
3. **Klavye.** e2e Tab ve Enter ile atla bağlantısını kullanır.
4. **Dar ve geniş ekran.** 1440 ve 390 genişlikte sekiz ekran açılır. axe serious/critical ihlal aramaz; bulunan ihlal testi düşürür.

Bu koşuda `make e2e` çıktısı `e2e ok` oldu (mühür düzeltmesinden sonra yeniden koşuldu). Commit öncesi `make check` yeşil: web/app vitest 54, scanners vitest 661, opa 332/332, korpus TP=366 FP=0 FN=0. Önceki zamanlanmış koşu 189 s sürdü. İlk JS+CSS 676347 bayt, tavan 700000 (WASM hariç, sıkıştırılmamış).

## Çalışanlar

- `web/app` API'ye Vite vekiliyle gider. Erişim jetonu bellektedir. PKCE doğrulayıcı ve `state` yönlendirme turunda `sessionStorage`'dadır. `finishLogin` aynı kodu ikinci kez IdP'ye göndermez.
- Paket `pqtrail-package/v0.1` sürümü, 32 MiB tavanı, CBOM bileşen listesi ve değerlendirme `results`/`findings` alanları denetlenir. Uymayan paket "The evidence package could not be read." yazar. Doğrulama ekranı da aynı denetime bakar; WASM `ok` gelse bile okunamayan pakette mühür doğrulanmış olmaz.
- WASM `ok: true` yedi denetimi sırayla ister: `ed25519`, `ml-dsa-65`, `merkle-inclusion`, `checkpoint`, `witness-time`, `trust-chain`, `decision-validity`. Eksik satır mühür yakmaz.
- Eksik veya `unresolved` kripto çözünürlüğünde kaybolan bulgu `unverified` kalır; arayüz "Could not be verified" / "Konnte nicht verifiziert werden" gösterir. Dosya bileşeni taramayı eksik saymaz; envanter yalnız `cryptographic-asset` satırı listeler.
- `GET /v1/scans/{scanID}/evidence-package` proje `viewer` veya `auditor` bağına açıktır. Günlük ucu `auditor` ister.
- Elle yazılmış `web/app/src/api.ts` yolları `api/openapi.yaml` ile sözleşme testine bağlıdır.
- Yol paneli yaprak özetini zarftan hesaplar; saklı `leaf_hash` yazılmaz.

## İnceleme

F5-1 incelemesi yüksek 0, orta 7, düşük 6. Kapanış incelemesi yüksek 0, orta 4, düşük 4: dosya bileşenleri gerçek taramayı eksik sayıyordu; yalnız `auditor` kanıt paketinde 403 alıyordu; WASM şeması yedi denetimi istemiyordu; CBOM ve değerlendirme türsüz okunuyordu. Bu dört orta kapatıldı.

Kapanış düzeltme incelemesi yüksek 0, orta 2, düşük 4: okunamayan paket doğrulama mührünü yakabiliyordu; kapanış metni bunu erken kapalı yazmıştı. Mühür `verifiedForPackage` ile bağlandı; `results` ve `components` zorunlu liste oldu; sözleşme testi istemci işlevlerini çağırır.

Yeniden inceleme yüksek 0, orta 0, düşük 3. Açık düşük: e2e hâlâ tek tarama yükler; doğrulama ekranı okunamayan paketi WASM şema cümlesiyle anlatır; değerlendirme ayrıştırıcısı yalnız ilk `results` öğesine bakar. Ayrıntı: `docs/notes/review-F5.md`.

## Faz sonu fuzz

Hedef başına 30 saniye, 35 hedef. 19.12.2026 koşusu: 35 geçti, 0 düştü, çökme yok (`FUZZ_DONE fail=0`).

## Çalışmayanlar ve sınırlar

- e2e hâlâ tek tarama yükler. Aynı paket baytı ikinci tarama kimliği üretmez. İki tarama farkı depo testindedir; tarayıcı geçmişinde ikinci tarama satırı bu koşuda yoktur.
- Okunamayan paket doğrulama ekranında mühür yakmaz; ekran cümlesi yine de WASM şema hatasını kullanır.
- Paket değerlendirmesinde yalnız ilk `results` öğesinin bulguları alan alan okunur. F4 paketinde tek sonuç vardır.
- Tanık imzası yalnız Ed25519'dur. Tanık bağımsız değilse zaman kendi beyanıdır.
- Tek kullanım çevrimdışı doğrulayıcıda yoktur.
- Arayüz dili EN/DE'dir. Kaynak ileti İngilizce kalabilir.
- Prototip `web/prototype/` yerinde durur; ürün arayüzü `web/app/` altındadır.
