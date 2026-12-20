# F8 raporu

Tarih: 20.12.2026. İlk public kaynak bu ağaçtır. Eski f4–f7 geçmişi yoktur; tek kök commit vardır. Release artefaktları ayrıca eklenir. GoReleaser 2.20.6 ve cosign v2.6.6 resmi GitHub yayınlarından indirildi.

## Yapılanlar

- Temiz public ağaç için `scripts/export-public.sh` ve `scripts/check-public.sh`. Eski geçmiş kopyalanmaz. İç günlük, inceleme notları ve silinecek artıklar dışarıda kalır.
- README, `docs/release.md`, `docs/demo.md`, `docs/public-export.md`.
- `.goreleaser.yaml`: linux/darwin, amd64/arm64, CGO kapalı, yayın kapalı.
- Yerel snapshot: dört arşiv, SHA-256, yerel SLSA provenance. `pqtrail version` sürüm ve commit basar.
- cosign yerel imza betiği yazıldı. İmza yerel cosign anahtarıdır; `--tlog-upload=false`. Doğrulama `--insecure-ignore-tlog` kullanır. Rekor şeffaflığı yoktur.
- Kendi CBOM: `demo/own-cbom-2026-12-19/`, digest `sha256:8850867d81a4dd2f77bc6735aef59f988225b4ff223c900e1d40b87d7a71bd20`.
- Demo: `demo/f8-senaryo-2026-12-19/`.

## Kabul durumu

| Ölçüt | Durum |
|---|---|
| İmzalı sürüm | İmzalı GitHub release, provenance ve CBOM release sayfasında birlikte durur. Biri eksikse "doğrulanabilir sürüm" denmez. Snapshot sürüm değildir |
| Provenance doğrulaması | Yerel kayıttır. SLSA Build L3 değildir |
| Kendi CBOM şeması | CycloneDX 1.7; JS/TS tarayıcısına dayanır; Go envanteri değildir |
| Public geçmiş | İlk public kaynak bu ağaçtır; eski f4–f7 geçmişi yoktur; tek kök |

İmzasız snapshot sürüm diye yazılmaz. F7 PR ve issue gönderilmedi. Dondurulmuş dış ölçüm 0,933 / 0,833 kalır. Üretim için değildir.

## Sınırlar

- GoReleaser kuru koşusu public kök commit üzerinde `make release-snapshot` ile alınır. Yerel `snapshot-local` aynı platformları `go build` ile üretir.
- Keyless cosign denenmedi.
- Dokümantasyon sitesi, video ve blog yok.
- Kendi CBOM JS/TS tarayıcısına dayanır; Go envanteri değildir. Dondurulmuş dış ölçüm 0,933 / 0,833 kalır.
- İmza yerel anahtardır; Rekor şeffaflığı yoktur.
