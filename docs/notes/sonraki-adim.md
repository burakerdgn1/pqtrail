# Sonraki adım

Tarih: 20.12.2026. Bu not, public yayın sonrası önerilen sırayı tutar. F7 bakımcı yanıtı beklenirken proje durmaz.

## Sıra

1. Public vitrinin insan işleri: `SECURITY.md` iletişim adresi ve age açık anahtarı 20.12.2026'da yayımlandı. Özel anahtar repo dışındadır. GitHub depo açıklaması aynı gün yazıldı.
2. F8 görünür kalanı: demo videosu ve kısa blog. Taslaklar: `docs/demo-video.md`, `docs/blog-draft.md`. Yükleme ve yayın yeri Burak'tadır. Ayrı dokümantasyon sitesi şart değil.
3. Ürün boşluğu: JS/TS tarayıcı. Dondurulmuş dış ölçüm precision 0,933, recall 0,833 kalır. Sözleşmeye göre kalan gerçek tarayıcı hatası bu turda görülmedi. Eski sayılar değişmez.
4. Public deneme yolu: `make demo` geçici dizinde tarama, verify ve bozulmuş paket kontrolü yapar.
5. F7 arka planda kalır. CBOMkit PR https://github.com/cbomkit/cbomkit/pull/467 ve sonar-cryptography #521 yanıtları kayda geçer. Benchmark yazısı tartışma olmadan F7 kabulü sayılmaz.

## Şimdi başlanmayacaklar

- Go envanteri: yeni tarayıcı fazı; önce JS/TS recall.
- Yeni UI cilası: F5.2 kapandı.
- Bakımcılara tekrar ping: yanıt yok diye üst üste yazılmaz. Gelen yanıta cevap verilir.

## 20.12.2026 CBOMkit yanıtı

Bakımcı `n1ckl0sk0rtge` PR #467 için tabanın `2.x` olmasını istedi. `#475` sonrası web uygulaması, API ve OPA `2.x` üzerinde. Yalnız tabanı değiştirmek `main` kaynaklı sekiz ilgisiz dosyayı PR'a katar. İstenen işlem: politika commit'ini `2.x` üzerine replay etmek, tabanı `2.x` yapmak, kontrolleri yeniden koşmak, fork'a `--force-with-lease` ile itmek. Yeni PR açılmaz. Tabanı yazar değiştiremezse bakımcılar push sonrası değiştirir.

Yerel kontrol (aynı gün): rebase `~/Code/cbomkit-pr` üzerinde temiz geçti; `2.x` karşısında yalnız beş politika dosyası kaldı; dosyalar pqtrail paketiyle bayt bayt aynı; `small.cbom.json` için `opa eval` 9 bulgu verdi. Fork `tr-02102-1-opa` `--force-with-lease` ile `fcb5ff5` oldu. PR tabanı `2.x`. Yanıt: https://github.com/cbomkit/cbomkit/pull/467#issuecomment-7888735111. Canlı 2.x sunucusu kurulmadı.
