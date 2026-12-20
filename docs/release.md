# Yayın

GitHub kaynağı private'tır; herkese açık değildir. v0.8.0 imzalı artefaktlar private depodadır: arşivler, `.sig` dosyaları, `checksums.txt`, `provenance.json`, `cbom.json` ve `cosign.pub`. İmzalı GitHub release, provenance ve kendi CBOM release sayfasında birlikte durur. Biri eksikse sürüm "doğrulanabilir" diye yazılmaz.

GoReleaser 2.20.6 ve cosign v2.6.6 resmi GitHub yayınlarından alındı; SLSA doğrulayıcı inmedi. Provenance yerel kayıttır; SLSA Build L3 değildir. İmza yerel cosign anahtarıyla üretilir; `--tlog-upload=false`. Doğrulama `--insecure-ignore-tlog` kullanır. Rekor şeffaflığı yoktur. Kendi CBOM JS/TS tarayıcısına dayanır; Go envanteri değildir. Dondurulmuş dış ölçüm 0,933 / 0,833 kalır. F7 tartışması açıktır; maintainer yanıtı yoktur; benchmark yazısı yoktur; F7 kapanmadı. Üretim için değildir.

## İkili

`pqtrail version` sürümü ve commit'i basar. `make build` bunları `git rev-parse --short HEAD` ile gömer.

## GoReleaser

Yapılandırma: `.goreleaser.yaml`. `linux`/`darwin`, `amd64`/`arm64`, `CGO_ENABLED=0`. `release.disable: true`; yayın Burak onayına bağlıdır.

```
make release-snapshot
```

Araç yoksa hedef `missing tool: goreleaser` ile düşer, atlanmaz.

GoReleaser yokken yerel snapshot:

```
make snapshot-local
```

Çıktı `dist-snapshot/`: dört arşiv, `checksums.txt`, `provenance.json`. Bu snapshot imzasızdır ve sürüm değildir.

## Sağlama

Her arşivin SHA-256 değeri `checksums.txt` içindedir. Bir bayt değişince doğrulama düşer.

```
scripts/verify-release.sh dist-snapshot "$(git rev-parse --short HEAD)"
```

## cosign, yerel anahtar

İmza kimliği Burak seçer (F8 H2). Keyless Fulcio/Rekor ağ ister; bu hazırlık onu çalıştırmaz. Yerel anahtar yolu:

1. cosign kurulur; özel anahtar repoya girmez.
2. `cosign generate-key-pair` çıktısı repo dışında durur. Parola `COSIGN_PASSWORD` ile verilir; dosyaya yazılmaz.
3. `make sign-local DIST=dist-snapshot COSIGN_KEY=/path/outside/repo/cosign.key`
4. İmza yerel anahtarla üretilir; `--tlog-upload=false` olduğu için Rekor'a yazılmaz. Açık anahtar yayımlanır. Doğrulama:

```
scripts/verify-release.sh dist-snapshot COMMIT cosign.pub
```

Doğrulama `--insecure-ignore-tlog` kullanır; imza kamu günlüğünde aranmaz. Yanlış anahtar, eksik `.sig` veya başka commit düşer. Ayrıntılı adımlar: `docs/notes/insan-gerekli.md`.

## SLSA provenance

`provenance.json` in-toto Statement v1 ve SLSA provenance v1 biçimindedir. Özne arşiv SHA-256'sıdır; `gitCommit` kaynak commit'tir. Oluşturucu `https://pqtrail.dev/local-builder/local-snapshot` kaydıdır. Bu, barındırılan SLSA Build Level 3 değildir.

## Kendi CBOM

```
make build
bin/pqtrail keygen --keys /tmp/pqtrail-own-keys
PQTRAIL_KEYS=/tmp/pqtrail-own-keys PQTRAIL_LOG=/tmp/pqtrail-own-log make own-cbom
```

Kayıt: `demo/own-cbom-2026-12-19/`. Şema: CycloneDX 1.7. JS/TS tarayıcısı Go kaynaklarını görmez. Dondurulmuş dış ölçüm 0,933 / 0,833 değişmez.

Provenance veya CBOM yoksa sürüm "doğrulanabilir" diye yazılmaz.
