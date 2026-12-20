# Demo senaryosu

Tek anlatı. Komutlar depo kökünden, `make build` sonrası.

## 1. Tarama

```
bin/pqtrail keygen --keys /tmp/pqtrail-demo-keys
bin/pqtrail scan corpus/migrate-app --profile de-finance@2026-12 \
  --log /tmp/pqtrail-demo-log --out /tmp/pqtrail-demo-out --keys /tmp/pqtrail-demo-keys
```

Beklenen: `out/cbom.json`, `evaluation.json`, `bundle.json`. MD5 ve RSA kullanımları görünür. Tarayıcı sınırı: dondurulmuş dış ölçüm precision 0,933, recall 0,833.

## 2. İmza ve günlük

Tarama paketi hibrit imzalar ve yerel günlüğe yazar. Tanık isteğe bağlıdır; bağımsız işletilmezse zaman kendi beyanıdır.

## 3. Doğrulama

```
bin/pqtrail verify /tmp/pqtrail-demo-out/bundle.json --log /tmp/pqtrail-demo-log \
  --keys /tmp/pqtrail-demo-keys --reevaluate
```

Bir bayt bozulunca `verify` düşer.

## 4. İsteğe bağlı F4 / F6

- F4 kabul paketi: `demo/f4-uctan-uca-2026-12-18/`, WASM sayfası `demo/wasm-verify/`.
- F6 örnek uygulama: `corpus/migrate-app` üzerinde onaylı yama ve `pqtrail rescan`. Hibrit TLS ucunda `X25519MLKEM768` yoksa bulgu açık kalır; "kuantum güvenli" yazılmaz.

## 5. Yayın artefaktı

v0.8.0 imzalı artefaktlar private GitHub deposundadır. Yerel snapshot:

```
make snapshot-local
scripts/verify-release.sh dist-snapshot "$(git rev-parse --short HEAD)"
```

cosign imzası araç kurulunca eklenir. Kendi CBOM: `demo/own-cbom-2026-12-19/`.

Kayıtlı koşu: `demo/f8-senaryo-2026-12-19/`. Video çekilirse aynı adımlar; bu depo video yüklemez.
