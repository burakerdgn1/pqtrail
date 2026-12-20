# pqtrail

Kod tabanındaki kriptografiyi bulur, CycloneDX 1.7 CBOM'a çevirir, BSI TR-02102-1'e göre değerlendirir ve her adımı Ed25519 + ML-DSA-65 hibrit imzayla imzalayıp yerel bir şeffaflık günlüğüne yazar. Ayrıntı: `docs/PLAN.md`, kararlar: `docs/adr/`.

**Durum: F1–F6 tamam. F7 PR ve issue gönderilmedi. İlk public kaynak bu ağaçtır; eski f4–f7 geçmişi yoktur, tek kök commit vardır. Release artefaktları ayrıca eklenir: imzalı GitHub release, provenance ve CBOM release sayfasında birlikte durur; biri eksikse "doğrulanabilir sürüm" denmez. İmza yerel cosign anahtarıdır (`--tlog-upload=false`); doğrulama `--insecure-ignore-tlog`; Rekor şeffaflığı yoktur. Provenance yerel kayıttır; SLSA Build L3 değildir. Erken geliştirme; üretim için değil.** Ölçümler: `docs/notes/olcum-heldout.md`, `docs/notes/olcum-dis-korpus.md`, `docs/notes/olcum-f3.md`, `docs/notes/olcum-f6-redteam.md`. Demo: `demo/npm-2026-12-17/`, `demo/f4-uctan-uca-2026-12-18/`, `demo/f8-senaryo-2026-12-19/`. F4 sınırı: `docs/notes/f4-rapor.md`. F5 sınırı: `docs/notes/f5-rapor.md`. F6 sınırı: `docs/notes/f6-rapor.md`. F7 planı: `docs/plan/F7.md`. F8 planı: `docs/plan/F8.md`.

## Durum tablosu

| Parça | Durum | Ölçüm / not |
|---|---|---|
| JS/TS tarayıcısı (node:crypto, WebCrypto, jose, jsonwebtoken, node-forge, @noble, bcrypt) | Çalışıyor, **ölçüm hedefi tutmadı** | Dondurulmuş dış ölçüm (60 örnek, 17.12.2026): precision 0,933, recall 0,833. Ayrı tutulan korpus ilk ölçümü: 0,888 / 0,769. Geliştirme korpusundaki 1,0 / 1,0 örneklem içidir, başarı ölçüsü değildir |
| CycloneDX 1.7 CBOM, resmi şema doğrulaması, kararlı bom-ref, RFC 8785 JCS | Çalışıyor | Fuzz testli |
| Politikalar (Rego): TR-02102-1 2026-01 (65 kural), BaFin AM 11/2026 | Çalışıyor | Üç paket için 226 opa testi; yoruma dayalı noktalar paketlerin `UNVERIFIED.md` dosyalarında |
| NIS CG yol haritası politikası | Çalışıyor, yalnız ikincil kaynaktan | Birincil metin bekleniyor: `docs/notes/insan-gerekli.md` |
| Bağlam dosyası, Mosca modeli, yol haritası | Çalışıyor | Bağlam imzalı değerlendirmeye girer |
| CBOMkit OPA dışa aktarımı (`pqtrail export cbomkit`) | CBOMkit 2.5.0 yerelde denendi | Resmi imaj, yama uygulanmış OPA ağacı: `docs/upstream/cbomkit-2.5.0-local-run.md`. MD5, SHA-1 imzası, AES-ECB, 3DES, RC4 ve kısa RSA CBOMkit'te `Not Quantum Safe` görünür. TR-02102-1 yaması **gönderilmedi** |
| Markdown rapor | Çalışıyor | Golden test |
| in-toto + DSSE, Ed25519 **ve** ML-DSA-65, Tessera POSIX günlüğü, `pqtrail verify --reevaluate` | Çalışıyor | Negatif testler: `docs/notes/f1-rapor.md` |
| Checkpoint hibrit imzası (Ed25519 + ML-DSA-65), tanık zaman imzası | Çalışıyor | `pqtrail witness`, `scan --witness-url`, `verify --witness`; tanık imzası yalnız Ed25519 ve bağımsız işletilmezse "kendi beyanı zaman"dır. F4 öncesi paketler `--allow-legacy` ister (ADR 0010) |
| TLS (yalnız izin listesi), sertifika/anahtar dosyası, konteyner imajı taraması, CBOM içe alma | Çalışıyor | Sınırlar ve ölçüm: `docs/notes/f3-rapor.md`, `olcum-f3.md` |
| Sunucu | Çalışıyor | Postgres 17, OpenAPI 3.1, OIDC (RS256/ES256), RBAC, envanter, dört onay ifadesi, tek tüketim, tanık politikası. Tek kullanım ve paketten sonraki iptal yalnız sunucudadır. Ayrıntı: `docs/notes/f4-rapor.md` |
| UI (`web/app`) | Çalışıyor | OIDC PKCE, sekiz ekran, WASM mühür. e2e ve axe `make e2e`. İlk JS+CSS 676347 / 700000 bayt (WASM hariç). Ayrıntı: `docs/notes/f5-rapor.md` |
| Geçiş (playbook, yeniden tarama farkı, hibrit TLS, onaylı yama) | Çalışıyor, sınırlı | Kural önerici varsayılandır; yerel model yalnız `127.0.0.1`. Örnek uygulamada MD5 ve RSA imza yaması kural önericiyle uygulanır. `qwen2.5-coder:7b` red teaming 5/16; kapı 16/16. Hibrit grup yoksa bulgu açık kalır. Apply `--log` / `--keys` güven belgesinin günlük kimliğine bağlıdır. Ayrıntı: `docs/notes/f6-rapor.md` |
| F7 upstream hazırlığı | Yerel, gönderilmedi | CBOMkit OPA yaması yerelde 2.5.0'a uygulandı. sonar-cryptography issue taslağı `docs/upstream/`. Fork, PR ve yazışma: `docs/notes/insan-gerekli.md` |
| F8 yayın | İlk public kaynak bu ağaçtır | Eski f4–f7 geçmişi yoktur; tek kök. Release artefaktları ayrıca eklenir. İmza yerel cosign anahtarı, `--tlog-upload=false`, doğrulama `--insecure-ignore-tlog`; Rekor şeffaflığı yok. Provenance yerel kayıt, SLSA Build L3 değil. Kendi CBOM JS/TS tarayıcısına dayanır; Go envanteri değildir. Dondurulmuş dış ölçüm 0,933 / 0,833. F7 PR/issue gönderilmedi |

## Kurulum

Kaynak derleme:

```
# Go >= 1.27, Node, OPA. Makefile hiçbir şey indirmez.
npm ci --ignore-scripts --prefix scanners/jsts
npm ci --ignore-scripts --prefix web/app
make build
bin/pqtrail version
```

Yayımlanmış ikili henüz yok. Yerel snapshot `make snapshot-local` ile üretilir; imzasızdır ve sürüm sayılmaz. GoReleaser ile `make release-snapshot` aynı platformları üretir. Ayrıntı: `docs/release.md`.

`make check` tam yerel CI'dır; eksik araçta durur.

## Komutlar

```
bin/pqtrail keygen --keys ./pqtrail-keys
bin/pqtrail scan corpus/migrate-app --profile de-finance@2026-12 --log ./pqtrail-log --out ./out --keys ./pqtrail-keys
bin/pqtrail verify ./out/bundle.json --log ./pqtrail-log --keys ./pqtrail-keys --reevaluate
bin/pqtrail export cbomkit --policy tr-02102-1@2026-01 --out ./cbomkit-policy
```

Sunucu, UI ve geçiş: `pqtrail server …`, `web/app`, `pqtrail migrate`, `pqtrail rescan`, `pqtrail hybrid`. Tanığı günlüğü tutandan başka biri işletmelidir.

Politika paketleri `policy/` altındadır. Doğrulanmamış noktalar her paketin `UNVERIFIED.md` dosyasındadır. Tehdit modeli: `docs/threat-model.md`. ADR listesi: `docs/adr/`.

## Tanık (zaman kaynağı)

Tanığı günlüğü tutandan **başka biri** işletmelidir; yoksa zaman kendi beyanıdır.

```
pqtrail witness keygen --dir w --name auditor.example/witness
pqtrail witness serve --dir w --state w/state.json --init --log-keys <günlüğün açık anahtarları>   # --init yalnız ilk açılışta
pqtrail scan ... --witness-url http://127.0.0.1:7381 --witness w/witness.vkey
pqtrail verify bundle.json --log L --keys K --witness w/witness.vkey [--max-age 24h]
```

## Demo

Tek anlatı: `docs/demo.md`. Kayıtlı çıktı: `demo/f8-senaryo-2026-12-19/`.

## Yayın ve public ağaç

Eski git geçmişi public olmaz. Temiz ağaç: `scripts/export-public.sh` ve `docs/public-export.md`. Public remote, imza kimliği, araç indirme, video ve blog Burak'tadır: `docs/notes/insan-gerekli.md`.

Kendi CBOM: `demo/own-cbom-2026-12-19/`. Tarayıcı JS/TS, anahtar dosyası, TLS ve imaj görür; Go standart kütüphane çağrıları bu CBOM'da yoktur. Dondurulmuş dış ölçüm 0,933 / 0,833 kalır.

## Geliştirme

```
make check   # tüm kontroller; eksik araç varsa hatayla durur, hiçbir şey indirmez
```

Lisans: Apache-2.0. Güvenlik: `SECURITY.md`.
