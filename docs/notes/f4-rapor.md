# F4 raporu

Tarih: 18.12.2026. Kapsam: Postgres, API, envanter, kararlar, dört göz, tek kullanımlık onay, OIDC, RBAC, WASM doğrulayıcı. UI bu fazda yok.

## Plan §4 kabul ölçütleri

Plan satırı: "API sözleşme testleri; Testcontainers entegrasyon testleri; kanıt paketi tarayıcıda doğrulanıyor."

1. **API sözleşme testleri.** Sözleşme `api/openapi.yaml` (OpenAPI 3.1, ADR 0011). Üretilen kapı ve rol matrisi `internal/httpapi` testlerinde, uçların 400/403/404/409/503 yanıtları `internal/httpapi/approval_test.go` ve `internal/httpapi/server_test.go` içindedir. `make check` bu paketleri `-race` ile çalıştırır.

2. **Testcontainers entegrasyon testleri.** `internal/store` ve `cmd/pqtrail` Postgres 17'yi `postgres:17@sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49` ile açar. Ryuk `testcontainers/ryuk:0.14.0@sha256:7c1a8a9a47c780ed0f983770a662f80deb115d95cce3e2daa3d12115b8cd28f0` olarak süreç başına bir kez başlar; `TestRyukRunningContainerMatchesPinnedDigest` çalışan kabın imaj kimliğini bu pine eşitler. Docker yoksa test atlanmaz, düşer. `TestApprovalConsumeOnce` elli paralel tüketimden birinin kabul edilmesini bekler. `TestF4CloseDemo` tanıklı gerçek taramayı yükler, iki onaydan sonra raporda `kabul edildi` arar, ikinci tüketimin 409 olduğunu ve iptalin rapordan düştüğünü doğrular.

3. **Kanıt paketi tarayıcıda doğrulanıyor.** Kabul edilmiş paket `demo/wasm-verify/f4-package.json` dosyasındadır. Sayfa düğmesi bu paketi `f4-ed25519.pub`, `f4-mldsa65.pub`, `f4-checkpoint.vkey`, `f4-witness.vkey` ve `f4-trust-root` ile okur. `TestF4DemoPackage` aynı JSON'u yerel ikili ve `GOOS=js GOARCH=wasm` ikilisine verir; çıktılar eşittir, `ok` doğrudur, tanık zamanı boş değildir, karar `valid` ve gerekçesi boştur. Sayfa bu oturumda bir tarayıcı penceresinde açılmadı. OPA wasm ikilisinde yoktur; karar, gömülü politika özetine ve imzalı değerlendirmeye bakar.

## Uçtan uca demo

`demo/f4-uctan-uca-2026-12-18/`. Akış o dizindeki README'dedir. Kabul raporu `out/report.md` içinde `kabul edildi (bela, cem; until 2027-01-17)` yazar. Değerlendirme özeti `sha256:c1cffa25fa7b72317be93184a4b63527946ba504ee4e7e052665c3c855ab3f5c` olarak kaldı. Tanık zamanı `2026-12-18T22:42:52Z`. İkinci tüketim `HTTP 409: approval already consumed`. İptalli rapor `after-revoke/report.md` bu ibareyi taşımaz. `--reevaluate` her iki pakette de imzalı raporu yeniden üretir (`verify-accepted.txt`, `verify-revoked.txt`).

## Çalışanlar

- Tarama, yayımlanan CBOM'a kural içerik özetini ve bulgu parmak izini basar. Konumu olmayan veya içe aktarılmış satır damgasız kalır. Bozuk özet taramayı düşürür. Kanıt: `TestFingerprintScan` gerçek `pqtrail scan` çıktısına bakar; korpusa bakmaz.
- Talep, onay, tüketim ve iptal günlüğe yazılır. Sıra pending commit, append, kalıcı satırdır. Şema sürümü 7.
- Tüketim zamanı güven dosyasındaki tanık listesinden gelir. Gerekli sayı 1'dir. Liste dışındaki imza sayılmaz.
- `--server` talep tarihi tanık zamanının UTC günüdür. İstemci günlüğü, POST'tan önce kapatır.
- `cmd` uçtan uca testleri Ryuk'u kapatmaz.

## İnceleme

`docs/notes/review-F4.md`. Aralık `67a3c6f..a46162d`. İki alt ajan kodu yazmadı. İnceleme anında yüksek 1, orta 3, düşük 1. Y1 (bekleyen iptal varken tüketimin yazılması) kapatıldı: açılışta uzlaştırma, aynı zarfın yeniden denemesi, okunamayan günde append yok, 503 saklanmaz, bekleyen iptalde `Consume` yazmaz. Açık orta bulgular kapanışı durdurmaz: WASM karar günü checkpoint'teki son tanık saatidir, CLI imzalı `evidenceTime` kullanır; `finding_status` tek onay ve `now()` ile kabul sayar ve projeyi ayırmaz; aynı ifade özetine ikinci imza rebuild sırasında tüketim satırını düşürebilir. 500 yanıtı idempotency deposunda durur. 503 durmaz.

Faz sonu fuzz, hedef başına 30 saniye. 35 hedefin 33'ü ilk koşuda `PASS`. `FuzzMerge` ve `FuzzGlob` başlamadı: `-fuzz` deseni kardeş hedefle de eşleşti (`FuzzMergeModel`, `FuzzGlobReference`). İkisi `^FuzzMerge$` ve `^FuzzGlob$` ile 30 saniye yeniden koştu; ikisi de `PASS` (191.953 ve 270.094 çalıştırma). Çökme yok.

## Çalışmayanlar ve sınırlar

- UI yok.
- Tek kullanım çevrimdışı doğrulayıcıda yoktur.
- Kabul edilmiş paketin checkpoint'inden sonra gelen iptal, o paketin raporunda görünmez. WASM sayfası da bu paketi geçerli gösterir. İptal `after-revoke/` paketindedir ve sayfada yoktur.
- Tanık imzası yalnız Ed25519'dur. Tanık, günlüğü tutandan bağımsız değilse zaman kendi beyanıdır. Araç bunu ayırt etmez.
- Güven kökü dolu bir sunucu karar taşımayan taramayı, kökü boş bir sunucu karar taşıyan paketi reddeder. Demo taramayı boş kökle yükledi.
- Damgasız bulgu envanter satırı olmaz. İmzalı değerlendirmede kalır.
- Süper kullanıcı geçmiş tetikleyicisini atlayabilir (`docs/threat-model.md`, F4-5 eki).
- Sayfa tarayıcıda açılmadı. Wasm karşılaştırması `go test` ile yapıldı.
