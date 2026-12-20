# F1 bitiş raporu (15.12.2026)

**Komutlar**
```
make build                                    # bin/pqtrail + scanners/jsts/dist
bin/pqtrail keygen --keys pqtrail-keys
bin/pqtrail scan <repo> --policy tr-02102-1@2026-01 --log ./pqtrail-log --out ./out --keys pqtrail-keys
bin/pqtrail verify ./out/bundle.json --log ./pqtrail-log --keys pqtrail-keys [--reevaluate] [--extract DIR]
```
Demo: güncel demo `demo/npm-2026-12-17/`.

**Korpus ölçümü** (63 örnek, 115 beklenen occurrence): TP 115, FP 0, FN 0 → precision 1.000, recall 1.000; çözülemedi oranı 0.113 (13/115, beklenen 13 unresolved'ın 13'ü). **Uyarı:** örneklem içi ölçüm. Korpus ve tarayıcı aynı modelin ajanlarınca yazıldı, tarayıcı ajanı korpusu ve sözleşmesini okudu; eşleşme anahtarı (dosya, satır, ad, primitive, çözüm) aile/eğri/dolgu alanlarını kapsamıyor (bunlar ayrıca tam bileşen karşılaştırmasıyla 63/63 eşleşti). Bağımsız genelleme ölçüsü değildir.

**Doğrulayıcı negatif testleri** (hepsi açık hata mesajıyla başarısız): kanıt paketinde 1522 tek bayt değişikliği, CLI'da 97 konum; zarf takası; Ed25519 ya da ML-DSA imzasının silinmesi/bozulması; günlükten son kaydın çıkarılması ve giriş paketinin kesilmesi; tile/checkpoint değişikliği ve geri sarma; yanlış checkpoint anahtarı; farklı politika sürümüyle (`--policy tr-02102-1@2025-01`) ve değiştirilmiş politika içeriğiyle yeniden değerlendirme. Fuzz: JCS, CBOM, bundle, zarf, ifade, checkpoint, politika ref'i.

**`make check`**: yeşil. Soğuk önbellekle 33 s, sıcak 14 s (Go `-race` testleri, golangci-lint, govulncheck: 0 erişilen zafiyet, vitest 28, opa test 89/89, şema testi, korpus ölçümü).

**Bağımsız inceleme**: `docs/notes/review-F1.md`. 2 yüksek bulgu (hedefte `git status` üzerinden kod çalıştırma; çalışma dizininden tarayıcı/politika yükleme) giderildi ve regresyon testleri eklendi. Orta bulgulardan O3–O5 giderildi, O1/O2 kısmen, O6 belgelendi.

**Bilinen eksikler → F2**: test dosyası/üretim kodu ayrımı yok (tek "high" bulgu bir test dosyasından gelebiliyor); `sign(null, key)` için anahtar türü izleme yok; checkpoint imzası yalnız Ed25519, tanık yok; dirty/kapsama bilgisi imzalı predicate'te değil; `--date` geçersiz kılma işaretlenmiyor; politika paketi adı McEliece notunu yansıtmıyor; Ed25519 için iki yinelenen "low" bulgu; BaFin ve NIS CG politikaları, Mosca modeli yok.

**İndirilenler** (ayrıntı ve sağlama `docs/notes/indirmeler.md`): Go 1.27.5, golangci-lint 2.16.0, OPA 1.23.2 (Homebrew; ilk R2 onayıyla), govulncheck v1.11.0, x/crypto v0.61.0 ve OPA v1.23.2, Tessera v1.0.4, merkle v0.0.2, x/mod v0.44.0, jsonschema/v6 v6.0.3 (proxy.golang.org); typescript 6.0.3, vitest 5.1.2, @types/node 22.20.8 (registry.npmjs.org, `--ignore-scripts`); CycloneDX 1.7 şemaları (GitHub, etiket 1.7); BSI TR-02102-1 2026-01 ve Classic McEliece notu 2026-09-29 (bsi.bund.de); pdfjs-dist 6.5.438 (yalnız scratch, PDF→metin).
