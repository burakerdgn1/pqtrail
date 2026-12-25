# Demo: iki npm paketi, sertifika ve anahtar dosyaları (17.12.2026)

Hedefler, registry.npmjs.org'dan sürümü sabitlenerek indirilen `jose@6.3.1` ve `node-forge@1.4.5` (özetler: `docs/notes/indirmeler.md`). Paket kodu repoya konmaz ve çalıştırılmaz; tarayıcı yalnız okur (tarama öncesi ve sonrası dosya özetleri aynı).

Hedef dizinde iki şey bilinçli olarak farklıdır:

- `node-forge` paketinin `dist/` dizini (`lib/`'in küçültülmüş kopyaları) açılmadı.
- `jose` kodunu yalnız `dist/` altında yayımladığı için tarama `--include-generated` ile yapıldı.

`certs/` sentetiktir: her çalıştırmada üretilen bir CA, bir sunucu sertifikası ve üç özel anahtar (ECDSA P-384, RSA-2048, Ed25519). Özel anahtarlar saklanmaz; CBOM'da yalnız tür, konum ve parmak izi vardır. `context.json` örnek bir varsayımdır.

Yeniden üretmek için (anahtarlar her seferinde değiştiği için digest'ler de değişir). `out/` ve `log/` yeni olmalıdır; `context.json`'u boş bir dizine kopyalayıp `PQTRAIL_DEMO` olarak onu verin:

```
mkdir -p /tmp/pq/dl /tmp/pq/npm-packages/jose /tmp/pq/npm-packages/node-forge /tmp/pq/demo
(cd /tmp/pq/dl && npm pack jose@6.3.1 node-forge@1.4.5 --ignore-scripts --registry=https://registry.npmjs.org/)
tar -xzf /tmp/pq/dl/jose-6.3.1.tgz -C /tmp/pq/npm-packages/jose --strip-components 1
tar -xzf /tmp/pq/dl/node-forge-1.4.5.tgz -C /tmp/pq/npm-packages/node-forge --strip-components 1 --exclude 'package/dist'
cp demo/npm-2026-12-17/context.json /tmp/pq/demo/
make build && PQTRAIL_DEMO=/tmp/pq/demo PQTRAIL_DEMO_TARGET=/tmp/pq/npm-packages PQTRAIL_DEMO_KEYS=$PWD/pqtrail-keys go test -count=1 -run 'TestDemo$' ./cmd/pqtrail/
```

Kaydedilen kanıtı doğrulamak için (çıktı: `verify.txt`):

```
pqtrail verify demo/npm-2026-12-17/out/bundle.json --log demo/npm-2026-12-17/log --keys demo/npm-2026-12-17/trusted-keys --policy-root policy --reevaluate --allow-legacy
```

Bu demo F4 öncesi biçimdedir (`pqtrail-bundle/v0.1`, yalnız Ed25519 checkpoint imzası); bu yüzden `--allow-legacy` gerekir (ADR 0010). `verify.txt` o günkü ikilinin çıktısıdır.

Sonuç: 21 varlık; high 23, medium 17, low 17, info 7; `verify` ve `verify --reevaluate` o günkü paketle geçti.

Not (24.12.2026): `--reevaluate` bugün geçmez. `tr-02102-1@2026-01` bu demodan sonra sürümü değişmeden düzenlendi; kanıttaki özet `3330642f…`, bugünkü `b359804f…`. `--reevaluate` olmadan imza ve günlük doğrulaması sürer. Paket içerikleri 24.12.2026'dan beri testle sabittir.

## Sınırlar

- `jose` ve `node-forge` kripto kütüphaneleridir; tarayıcı API çağrılarını arar. `jose`'de algoritma çoğunlukla çalışma anında seçildiği için `UNRESOLVED` görünür. `node-forge`'un kendi JavaScript gerçeklemeleri (ör. AES, DES, MD5) genel olarak envantere girmez. Envanter bu paketlerin tam listesi değildir.
- TLS, konteyner imajı ve CBOM içe alma bu demoda yoktur.
- Tanık yok: günlüğü bağımsız kimse onaylamadı.
