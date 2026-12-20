# F4 uçtan uca, 18.12.2026

Bu dizin bir test koşusunun açık çıktısıdır. Özel anahtar yoktur. Koşu `cmd/pqtrail/f4_demo_test.go` içindeki `TestF4CloseDemo` ile üretildi. Aynı akış, `PQTRAIL_F4_DEMO` boşken de çalışır ve bu dizini yazmaz.

Sıra:

1. Gerçek JS/TS tarayıcısı `src/hash.js` içindeki `crypto.createHash('md5')` çağrısını ve `server.crt` sertifikasını taradı. Tanık `witness.example/w1` checkpoint'i kosign etti.
2. Karar zinciri taşımayan paket sunucuya yüklendi. Sunucunun güven kökü bu yüklemede boştu: dolu bir kök, karar taşımayan paketi reddeder.
3. Ada risk kabulü istedi. Bela ve Cem onayladı. İkinci taramanın raporu `out/report.md` içinde `kabul edildi` yazar. Değerlendirme özeti tarama boyunca değişmedi (`sha256:c1cffa25fa7b72317be93184a4b63527946ba504ee4e7e052665c3c855ab3f5c`).
4. Ada bir sertifika döndürme eylemi istedi, Bela onayladı, eylem bir kez tüketildi. İkinci tüketim HTTP 409 döndü (`consume.txt`).
5. Ada risk kabulünü iptal etti. `after-revoke/report.md` artık `kabul edildi` yazmaz. İptal, kabul edilmiş paketin içine girmez. O paketi doğrulamak iptali göstermez. İptalli tarama dört karar kaydı taşır (`verify-revoked.txt`).

`verify-accepted.txt` kabul edilmiş paketi `--reevaluate` ile doğrular. Tanık zamanı `2026-12-18T22:42:52Z`. Bu zamandan sonra doğrulamak için `--max-age` bu ana göre verilmelidir. Dosyadaki günlük yolu testin geçici dizinidir; buradaki kopya `log/` altındadır.

```
bin/pqtrail verify demo/f4-uctan-uca-2026-12-18/out/bundle.json \
  --log demo/f4-uctan-uca-2026-12-18/log \
  --keys demo/f4-uctan-uca-2026-12-18/keys \
  --witness demo/f4-uctan-uca-2026-12-18/witness.vkey \
  --trust-root "$(cat demo/f4-uctan-uca-2026-12-18/trust-root)" \
  --reevaluate --max-age 8760h
```

Aynı kabul paketi `demo/wasm-verify/f4-package.json` dosyasındadır. Sayfadaki "F4 paketini doğrula" düğmesi bu dosyayı `f4-*.pub`, `f4-checkpoint.vkey`, `f4-witness.vkey` ve `f4-trust-root` ile okur.

Damgası olmayan bulgu (bu taramada eğrisi çıkarılamayan algoritma satırı) envanter kimliği almaz. İmzalı değerlendirmede durur.

Tek kullanım yalnız sunucudadır. Çevrimdışı doğrulayıcı, paketin checkpoint'inden sonra günlüğe giren bir iptali o paketin raporuna işlemez.
