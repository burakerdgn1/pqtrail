# Faz B kapanış

Tarih: 21.12.2026. Dal `f7`. Bu not Faz B'yi kapatır. Tarayıcı bu notla değişmedi. Yeni ölçüm yok.

## B1

`corpus/jsts-heldout-4` 30 örnektir. İlk kullanım precision 0,976, recall 1,000. Kayıt `docs/notes/olcum-heldout-4-2026-12-21.md`.

## B2

Ölçüm CLI `TOTAL` basmadan 0 dönmez. Sözleşme düzeltmeleri: uncrypto / isomorphic-webcrypto `crypto` kökeni, libsodium `crypto_box` / `crypto_secretbox`, `hkdfSync` AES uzunluğu. İnceleme `docs/notes/review-jsts-b2.md`; yüksek 0.

Held-out-4 ikinci kullanım 0,976 / 1,000. Kayıt `docs/notes/olcum-heldout-4-ikinci-2026-12-21.md`.

Dış korpus sonraki kullanım 0,853 / 0,873. Bu sayı B2 öncesi taze ölçümle aynıdır. Hedef (precision ≥ 0,95, recall ≥ 0,90) tutmadı. Kayıt `docs/notes/olcum-taze-2026-12-21-b2.md`.

## Dondurulmuş kayıt

Dondurulmuş dış ölçüm 0,933 / 0,833 durur (`docs/notes/olcum-dis-korpus.md`). README Measurements değişmez. İç korpus 1,0 genel başarı değildir.

## Tarayıcı turu

Yeni tarayıcı turu bu notla açılmaz. Son izinli tur dış sayıyı oynatmadı. Kalan dış fark, tarayıcı ajanının okuyamayacağı korpustadır.

## Yerel bağ

`scanners/jsts/dist` f5 checkout'una sembolik bağdır. Bağı kaldırmak Burak kararıdır.
