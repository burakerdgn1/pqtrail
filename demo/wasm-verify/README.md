# Tarayıcıda doğrulama

Bu dizin, yerel bir `pqtrail-wasm` örneğini tarayıcıda çalıştırır. Sayfa yalnız bu klasördeki dosyaları okur.

## Açmak

Komutları `demo/wasm-verify` içinden çalıştırın:

```
make
python3 -m http.server
```

`make wasm` aynı ikiliyi üretir. Ardından tarayıcıda http://127.0.0.1:8000/ adresini açın.

Sayfa `valid-package.json` paketini, `ed25519.pub`, `mldsa65.pub`, `checkpoint.vkey`, `trust-root` ve `witness.vkey` dosyasıyla doğrular. `trust-root` içindeki değer, paketteki sürüm-1 trust yükünün `sha256:` özetidir. Paket bütünlüğü kabul edilir, tanık zamanı 2026-06-10T08:00:00Z'dir ve karar geçerlidir. Tanık, üretici programın içinde çalışan bir test tanığıdır; bağımsız bir taraf değildir. `corrupt-package.json` aynı paketin bir CBOM baytı değişmiş halidir ve reddedilir.

`tanıksız örneği doğrula` düğmesi `unwitnessed-package.json` paketini dener. Paket bütünlüğü kabul edilir (`ok` true). Karar `decision time not witnessed` olur: güvenilen tanık imzası olmadan karar günü belirlenemez.

`F4 paketini doğrula` düğmesi `f4-package.json` dosyasını `f4-ed25519.pub`, `f4-mldsa65.pub`, `f4-checkpoint.vkey`, `f4-trust-root` ve `f4-witness.vkey` ile doğrular. Bu paket `demo/f4-uctan-uca-2026-12-18/` akışının kabul edilmiş halidir. Tanık zamanı doludur. İptal bu paketin içine girmediği için karar geçerli görünür; iptalli paket `after-revoke/` altındadır ve bu sayfada yoktur.

Dört düğme, `unwitnessed-package.json` paketinden türetilmiş, ayrıştırmayı geçen bozuk paketleri dener: CBOM özetindeki bir karakter, imzalı onayın bitiş tarihi, bir DSSE imza baytı ve dahil etme kanıtındaki bir özet. Her biri kriptografik denetimde reddedilir. Sonuç yalnız sayfadaki metin alanına yazılır.

`make` şunları üretir; bunlar depoya eklenmez: `pqtrail.wasm`, `wasm_exec.js`.

Örnekler depo kökünden `go run demo/wasm-verify/gensample.go` ile yeniden üretilir; her çalıştırma yeni test anahtarları yazar.

Anahtar dosyaları genel test anahtarıdır. Bu dizinde özel anahtar yoktur.
