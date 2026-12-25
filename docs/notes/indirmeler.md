# İndirmeler

Her indirme: tarih, ad, sürüm, kaynak, doğrulama. Kaynak kuralı: go.dev, proxy.golang.org, registry.npmjs.org, projelerin resmi GitHub'ı, cyclonedx.org, bsi.bund.de, bafin.de, rfc-editor.org. Docker Hub yalnız iki resmi imaj için: `postgres:17` ve `testcontainers/ryuk` (onay: 17.12.2026), digest ile sabitlenir; başka imaj yok. F6 H2 istisnası (19.12.2026, Burak): yalnız Ollama ikilisi (`github.com/ollama/ollama` resmi yayın) ve `qwen2.5-coder:7b` (`ollama.com`). F7 istisnası (19.12.2026, Burak): yalnız resmi CBOMkit imajları `ghcr.io/cbomkit/cbomkit` ve `ghcr.io/cbomkit/cbomkit-frontend`, digest ile sabitlenir. F8 H3 istisnası (19.12.2026, Burak): yalnız resmi GitHub yayınları `goreleaser/goreleaser` ve `sigstore/cosign`.

| Tarih | Ad | Sürüm | Kaynak | Doğrulama / not |
|---|---|---|---|---|
| 15.12.2026 | Go toolchain | 1.27.5 | Homebrew (`brew upgrade go`; şişe go.dev kaynaklı) | R2 onayıyla (ilk liste). Homebrew sonraki listede yok; bundan sonra Homebrew kullanılmaz |
| 15.12.2026 | golangci-lint | 2.16.0 | Homebrew | R2 onayıyla |
| 15.12.2026 | opa | 1.23.2 | Homebrew | R2 onayıyla |
| 15.12.2026 | govulncheck | v1.11.0 | proxy.golang.org (`go install`) | go.sum checksum DB (sum.golang.org) |
| 15.12.2026 | typescript | 6.0.3 | registry.npmjs.org | `--ignore-scripts`, package-lock integrity |
| 15.12.2026 | vitest | 5.1.2 | registry.npmjs.org | aynı; toplam 66 paket lock'ta |
| 15.12.2026 | @types/node | 22.20.8 | registry.npmjs.org | aynı |
| 15.12.2026 | github.com/open-policy-agent/opa | v1.23.2 | proxy.golang.org | go.sum |
| 15.12.2026 | github.com/transparency-dev/tessera | v1.0.4 | proxy.golang.org | go.sum |
| 15.12.2026 | github.com/transparency-dev/merkle | v0.0.2 | proxy.golang.org | go.sum |
| 15.12.2026 | golang.org/x/mod | v0.44.0 | proxy.golang.org | go.sum |
| 15.12.2026 | github.com/santhosh-tekuri/jsonschema/v6 | v6.0.3 | proxy.golang.org | go.sum |
| 15.12.2026 | CycloneDX bom-1.7, cryptography-defs, jsf-0.82, spdx şemaları | etiket `1.7` (commit 4b3f5945) | raw.githubusercontent.com/CycloneDX/specification | `internal/cbom/schema/SHA256SUMS` |
| 15.12.2026 | BSI TR-02102-1 2026-01 (DE ve EN PDF) | 2026-01, 23.01.2026 | bsi.bund.de | `docs/sources/SHA256SUMS` |
| 15.12.2026 | BSI Classic McEliece notu (DE ve EN) | 29.09.2026 | bsi.bund.de | `docs/sources/SHA256SUMS` |
| 15.12.2026 | pdfjs-dist (yalnız scratch, repoya girmedi) | 6.5.438 | registry.npmjs.org | `--ignore-scripts`; PDF→metin çıkarımı için. `docs/sources/*.txt` bununla üretildi |

| 15.12.2026 | golang.org/x/crypto (dolaylı) | v0.48.0 → v0.61.0 (+x/sys v0.51.0, x/text v0.45.0) | proxy.golang.org | go.sum; govulncheck 17 erişilmeyen bulguyu kapatmak için |
| 15.12.2026 | BaFin Aufsichtsmitteilung 11/2026 (BA), HTML + çıkarılmış metin | 07.12.2026 | bafin.de | `docs/sources/SHA256SUMS` |
| 15.12.2026 | PQCA/cbomkit sürüm arşivi (yalnız OPA uyum arayüzü dosyaları repoda) | 2.5.0 (08.12.2026) | github.com/PQCA/cbomkit resmi sürüm etiketi | arşiv SHA-256 5a12e526…52cd; `docs/sources/cbomkit-2.5.0/` |

Bir kez apache.org'a gövdesi atılan durum kodu isteği yapıldı (F0), dosya alınmadı.
| 17.12.2026 | jose (yalnız demo hedefi, repoya girmedi) | 6.3.1 | registry.npmjs.org | `npm pack --ignore-scripts`; sha256 `02f2a6868ce73e86add2805a1dc0d2e427499ae7fdb9578fe57d723c1842effb` |
| 17.12.2026 | node-forge (yalnız demo hedefi, repoya girmedi) | 1.4.5 | registry.npmjs.org | aynı; sha256 `ffd1a5bb495774d88599c229b8d8b535f52a37cf432b0d54993d97c3c1ad3fc7` |
| 17.12.2026 | BSI TR-02102-2 (TLS), DE ve EN PDF | 2026-01 (27.01.2026) | bsi.bund.de (`SharedDocs/Downloads/{DE,EN}/.../BSI-TR-02102-2.pdf`) | `docs/sources/SHA256SUMS`; EN sha256 `a7f55c3403d45719287415d2698bf51e629aafe841e2e9867e8afe8749d238e5` |
| 17.12.2026 | pdfjs-dist (yalnız scratch, repoya girmedi) | 6.5.438 | registry.npmjs.org | `--ignore-scripts`; TR-02102-2 metin çıkarımı |
| 17.12.2026 | RFC 7465 (düz metin) | yayımlanmış RFC | rfc-editor.org (`/rfc/rfc7465.txt`) | `docs/sources/SHA256SUMS`; sha256 `0c619db38176f199f739dc696a2d3faabbe658ee82d59621c6d040d0b7cce2dd` |
| 17.12.2026 | RFC 7568 (düz metin) | yayımlanmış RFC | rfc-editor.org (`/rfc/rfc7568.txt`) | `docs/sources/SHA256SUMS`; sha256 `84e8adcafd4cde891e258342f9d5c3381f746d0ff40b196a8b83bb0b6a43c7d1` |
| 17.12.2026 | RFC 8996 (düz metin) | yayımlanmış RFC | rfc-editor.org (`/rfc/rfc8996.txt`) | `docs/sources/SHA256SUMS`; sha256 `a8250792df7fc533328f2021dbdcce847bbdfbc703de89a93e18ce165d4b8d14` |
| 17.12.2026 | RFC 9325 (düz metin) | yayımlanmış RFC | rfc-editor.org (`/rfc/rfc9325.txt`) | `docs/sources/SHA256SUMS`; sha256 `e3475381d056bde1eed65252954cce68250168454387f6799b38660806f215bc` |
| 17.12.2026 | C2SP `signed-note`, `tlog-checkpoint`, `tlog-cosignature`, `tlog-witness` (yalnız scratch, repoya girmedi) | main dalı | raw.githubusercontent.com/C2SP/C2SP | sha256: signed-note `bd9bf002294385e0cf3c79aac74b193a3831ccc7b32073fb00baa727653816ae`, checkpoint `528317ad4dabb0568a1c20728b74fdab6fbad99749cc2fb089e8fe92c8ddf00e`, cosignature `9cf3f0ef2690319697fcbb4d1e823b593d90a1769912fdcb859ab89a3f924fbe`, witness `c9eaf9f403f0e8b3e61229d19f174022b9d80a3851c8c008bfc0ca9ee1180b89` |


`github.com/transparency-dev/formats` (Tessera ile zaten inmişti) F4-1'de doğrudan bağımlılık oldu; yeni indirme yok.

| 18.12.2026 | github.com/jackc/pgx/v5 | v5.13.0 | proxy.golang.org | go.sum |
| 18.12.2026 | github.com/pressly/goose/v3 | v3.30.2 | proxy.golang.org | go.sum |
| 18.12.2026 | github.com/testcontainers/testcontainers-go ve modules/postgres | v0.45.0 | proxy.golang.org | go.sum; dolaylı olarak golang.org/x/exp `v0.0.0-20240325151524-a685a6edb6d8` → `v0.0.0-20261109185158-a52e3aef5920` |
| 18.12.2026 | postgres | 17 | Docker Hub resmi `library/postgres` | digest `sha256:2c8b5bd9fc09bfde001dd6a6f7cd19294a20be098d555b64c945a1de8a233a49`; `docker image inspect postgres:17` RepoDigests ile doğrulandı. Test sabiti `internal/store/store_test.go` `PostgresImage` |
| 18.12.2026 | testcontainers/ryuk | 0.14.0 | Docker Hub resmi `testcontainers/ryuk` | digest `sha256:7c1a8a9a47c780ed0f983770a662f80deb115d95cce3e2daa3d12115b8cd28f0`; `docker image inspect testcontainers/ryuk:0.14.0` ile doğrulandı. `TESTCONTAINERS_RYUK_CONTAINER_IMAGE` test başlamadan bu digest'e ayarlanır |
| 18.12.2026 | github.com/oapi-codegen/oapi-codegen/v2 | v2.9.0 | proxy.golang.org | `go get -tool .../cmd/oapi-codegen@v2.9.0`; go.sum. Dolaylı: kin-openapi v0.153.0, go-openapi/jsonpointer v1.0.2, oasdiff/yaml v0.1.3, oasdiff/yaml3 v0.0.16, theory/jsonpath v0.12.3, go.yaml.in/yaml/v4 v4.0.0, golang.org/x/tools v0.53.0. `go mod tidy` pgx grafiğindeki `jackc/puddle/v2` v2.2.3 toplamını da yazdı; kod onu içe aktarmaz |
| 18.12.2026 | github.com/oapi-codegen/runtime | v1.10.0 | proxy.golang.org | go.sum; üretilen `internal/httpapi` bunu içe aktarır. Dolaylı: apapsch/go-jsonmerge/v2 v2.0.0. Araç grafiğinden `oapi-codegen/nullable` v1.2.0 sağlama toplamı `go.sum`'da; kod onu içe aktarmaz |
| 19.12.2026 | react, react-dom | 19.3.1 | registry.npmjs.org | `npm install --ignore-scripts --save-exact`; `web/prototype/package-lock.json` integrity. F5-0 prototip |
| 19.12.2026 | @tanstack/react-router | 1.171.0 | registry.npmjs.org | aynı; dolaylı @tanstack/history 1.162.5, router-core 1.172.0 |
| 19.12.2026 | vite | 8.4.4 | registry.npmjs.org | aynı; geliştirme bağımlılığı |
| 19.12.2026 | @vitejs/plugin-react | 6.3.1 | registry.npmjs.org | aynı |
| 19.12.2026 | typescript | 6.0.3 | registry.npmjs.org | aynı; depodaki tarayıcı ile aynı sürüm |
| 19.12.2026 | @types/react, @types/react-dom | 19.3.4, 19.3.0 | registry.npmjs.org | aynı |
| 19.12.2026 | playwright | 1.66.1 | registry.npmjs.org | aynı; tarayıcı ikilisi indirilmedi, yerel Chrome kanalı kullanıldı. Lock toplam 62 paket |
| 19.12.2026 | @tanstack/react-query | 5.108.9 | registry.npmjs.org | `npm install --ignore-scripts --save-exact`; `web/app/package-lock.json`. F5-1 |
| 19.12.2026 | @xyflow/react | 13.1.0 | registry.npmjs.org | aynı; ADR 0013 |
| 19.12.2026 | vitest | 5.1.2 | registry.npmjs.org | aynı; `web/app` birim testi |
| 19.12.2026 | @axe-core/playwright | 4.14.1 | registry.npmjs.org | aynı; e2e erişilebilirlik. Lock toplam 106 paket |
| 19.12.2026 | Ollama | v0.40.24 | github.com/ollama/ollama resmi yayın `ollama-darwin.tgz` | sha256 `c80e7b0e96d5ba001f5c3a46c4d9eab36274c8a108c1523d093f68d0550a8eb1` (`sha256sum.txt` ile aynı). İkili sha256 `fa2d4d8231ad786459e705b39893581f44ba337c455890fd4f74571622d13991`. Kurulum `~/.local/src/ollama-0.40.24`, dinleme yalnız `127.0.0.1:11434`. F6 H2 yerel model |
| 19.12.2026 | qwen2.5-coder:7b | tag `7b`, kısa kimlik `dae161e27b0e` | ollama.com (`ollama pull`) | manifest sha256 `4aaba1ee422af93aad53ecbdfc8a159770cf254a9950b7a4304cf9ee3555ef31`; katman `sha256:60e05f2100071479f596b964f89f510f057ce397ea22f2833a0cfe029bfc2463` (4683074048 bayt); config `sha256:d9bb33f2786931fea42f50936a2424818aa2f14500638af2f01861eb2c8fb446`. Q4_K_M, 4.7 GB. F6 H2 |
| 19.12.2026 | golang.org/x/sys | v0.51.0 | proxy.golang.org (zaten `go.sum`'da, dolaylı) | Yeni indirme yok. `internal/migrate` `unix.Openat` için doğrudan bağımlılık yapıldı. `go.sum` değişmedi |
| 19.12.2026 | cbomkit/cbomkit kaynak arşivi (yama uygulamak için, repoya girmedi) | 2.5.0 | github.com/cbomkit/cbomkit resmi etiket `2.5.0` | SHA-256 `5a12e526e2b9db1801bdfa71f0d692716f777a18233817af5f148843937452cd` (önceki PQCA arşiviyle aynı) |
| 19.12.2026 | ghcr.io/cbomkit/cbomkit | 2.5.0 | GHCR resmi yayıncı `cbomkit` | index digest `sha256:a1808958b4ca65de90a7d861a17befee82ea077cfc2d30e815040661957eebb6`; linux/arm64 `sha256:c1fe13c643eba0334b84b645f0e7e485833747b3e7dcc4f71d1602998ea1209d`. `docker image inspect` RepoDigests ile doğrulandı |
| 19.12.2026 | ghcr.io/cbomkit/cbomkit-frontend | 2.5.0 | GHCR resmi yayıncı `cbomkit` | index digest `sha256:007635eea7c9987c97827179a16dd7ff4ea456d8979d08083a94635215900822`; linux/arm64 `sha256:68025cd20f4d5ed8d0e881c5dab45797c7e1871bc05599ae0f97954dfc4db81a`. `docker image inspect` RepoDigests ile doğrulandı |
| 19.12.2026 | GoReleaser | 2.20.6 | github.com/goreleaser/goreleaser resmi yayın `goreleaser_Darwin_arm64.tar.gz` | arşiv sha256 `461c96edf8f158459abb0bdcbdbb1ee68e63fd1fc211081c6a30cd9005bb3fe7` (`checksums.txt` ve GitHub asset digest ile aynı). `checksums.txt` sha256 `a54989a03321a952fa35e4905f5171e69170a3ba7b7861dc7f1ab68cf3022dea`. Kurulum `~/.local/bin/goreleaser`. F8 H3 |
| 19.12.2026 | cosign | v3.1.7 | github.com/sigstore/cosign resmi yayın `cosign-darwin-arm64` | sha256 `b631fe3891235e5359c0564b789b958862b36cb16ef476954caac7e57c150522` (`cosign_checksums.txt` ve GitHub asset digest ile aynı). `cosign_checksums.txt` sha256 `a993a0ba9c9b2a0dbf20eef97d5a1cd29b969e606c9ba6488ba568025b553a61`. Bu sürüm `--output-signature` / `--signature` bayraklarını kaldırdığı için imzada kullanılmadı; ikili `~/.local/bin/cosign-3.1.7` |
| 19.12.2026 | cosign | v2.6.6 | github.com/sigstore/cosign resmi yayın `cosign-darwin-arm64` | sha256 `0f2d189dcedbd5da8025072ab7ba27d76687164bf5f60ea3601050cc173363e4` (`cosign_checksums.txt` ve GitHub asset digest ile aynı). `cosign_checksums.txt` sha256 `d2a4be6a632b102ce5cf53533c4847c58f002d668344a325e5d713665e7f4173`. Kurulum `~/.local/bin/cosign`. Mevcut `sign-local.sh` / `verify-release.sh` bu CLI ile çalışır. F8 H3 |
| 20.12.2026 | cbomkit/cbomkit kaynak arşivi 2.5.0 (yama denemesi, pqtrail ağacına girmedi) | 2.5.0 | github.com/cbomkit/cbomkit resmi etiket `2.5.0` | SHA-256 `5a12e526e2b9db1801bdfa71f0d692716f777a18233817af5f148843937452cd` (önceki kayıtla aynı). Klon `~/Code/cbomkit-upstream/2.5.0`, commit `36b507227e15e95e2ec0573ca8140bd466535ebd` |
| 20.12.2026 | cbomkit/cbomkit kaynak arşivi main (yama denemesi, pqtrail ağacına girmedi) | main `f35e45d6449814d71632ec8d109d7a7b2c396841` | github.com/cbomkit/cbomkit varsayılan dal `main` | tarball SHA-256 `5e73b8281761eedf8a7b3025f03ab9a49ed3e207403f6a1e62f88ee72cdf2809`. Klon `~/Code/cbomkit-upstream/main` |
| 20.12.2026 | cbomkit/cbomkit klon `2.x` (yama denemesi, pqtrail ağacına girmedi) | 2.x `dcfc43b42d1d018c840eb8c60ab4829e1b4ce911` | github.com/cbomkit/cbomkit dal `2.x` | `~/Code/cbomkit-upstream/2.x`. 2.5.0 bakım hattı; `opa/` ağacı `main` ile aynı |
| 23.12.2026 | JS/TS tarayıcısının npm paketleri (`npm ci --ignore-scripts`; sürümler değişmedi) | `scanners/jsts/package-lock.json` (65 kayıt; typescript 6.0.3, vitest 5.1.2, @types/node 22.20.8) | registry.npmjs.org | Kilit dosyasındaki `integrity` değerleri npm tarafından denetlendi; kilit dosyası SHA-256 `80f1b82597cd5421bacb5777e0fceb3c9b0345c8238541d7921fda91557bfadd`. Neden: f7'ye kendi `node_modules` dizini (İ3-11) |

## 24.12.2026 — Gerçek dünya JS/TS korpusu (A2 B1-b)

Bu bölüm public kopyada yoktur: held-out korpusun paket listesini taşır (R8).

## 24.12.2026 — BSI kaynakları (A0b-C, C-1)

Hepsi `www.bsi.bund.de`'den. SHA-256 değerleri `docs/sources/SHA256SUMS` içindedir.

| Dosya (`docs/sources/`) | Adres | Neden |
|---|---|---|
| `BSI-Leitlinie-Umstellung-PQC-2026-09-11-de.pdf` | `/SharedDocs/Downloads/DE/BSI/Krypto/Leitlinie-Umstellung-PQC.pdf?__blob=publicationFile&v=3` | ulusal PQC kılavuzu (BMDS, BMI, BSI) |
| `BSI-TR-02102-Anwendungshinweise-2026-12-18-de.html` | `/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html` | ECC notu; yalnız web sayfası olarak var |
| `BSI-TR-02102-Anwendungshinweise-2026-12-18-en.html` | aynı sayfanın `/EN/` sürümü | İngilizce karşılık; Almanca geçerlidir |

Aynı adlı `.txt` dosyaları yerelde üretildi: PDF macOS PDFKit ile (`pdftotext` kurulu değil), HTML etiketleri silinerek.

## 24.12.2026 — cdxgen karşılaştırması ve içe aktarma denemesi (B1o-M2, D)

Hepsi registry.npmjs.org'dan `npm pack <paket>@<sürüm> --ignore-scripts` ile, geçici bir dizindeki ayrı önbelleğe. Sürümleri seçmek için aynı komut `--dry-run` ile çalıştı (yalnız kayıt bilgisi okur). Her arşiv npm kaydındaki `integrity` ile karşılaştırıldı; kurulum betiği çalıştırılmadı. Kurulum ağsız, arşivler açılarak yapıldı. Hiçbiri bu depoya girmedi.

| Paket | Sürüm | integrity / SHA-256 | Neden |
|---|---|---|---|
| @cyclonedx/cdxgen | 12.9.3 | `sha512-kKJ0EnP4kdGjRXfX105jmkTYVidwdIomUPyNtKkLpyqfDruU56/iKzG+Mn203jwjkrCrg0KsVEgvdzrQouSNwg==` | karşılaştırılan araç (M2) |
| cdxgen'in bağımlılıkları | 116 arşiv | ad, sürüm, `integrity` ve SHA-256: korpus deposunda `runs/2026-12-24/cdxgen/downloads.tsv` (SHA-256 `0834d8d0eef506b807804ba4f736509b0e3ea11cc072804ee35df761c0e6c259`; cdxgen'in kendisi de listededir) | cdxgen'i ağsız kurmak için |
| @simplewebauthn/server | 14.2.1 | `sha512-SXV9oOVsVoS22waxI5QvOVjUSZ+n7BTIbbMkl2MoAJ2D+EoCLaTUOVm454wVScLDmu//H3SpNfvDWrwZfsM2eA==`; SHA-256 `d96fe9eb84004ff277adf61c3043c30176b7289cc961b93f7e7153800fd448c4` | gerçek dış CBOM için kaynak (D); korpusta yok |
