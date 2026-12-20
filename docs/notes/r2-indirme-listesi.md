# R2 indirme listesi (onay bekliyor)

Sürüm: "onay anındaki son kararlı" olanlar kurulumda tam sürümle sabitlenir ve bu dosyaya yazılır. Hiçbiri onaysız kurulmaz.

## A. Araçlar (F0 `make check` için)

| # | Ad | Sürüm | Kaynak | Neden |
|---|---|---|---|---|
| A1 | Go toolchain | 1.27.x son yama | `brew upgrade go` ya da go.dev/dl | `crypto/mldsa` (ADR 0001, 0006); yerelde 1.26.1 var, mldsa yok |
| A2 | golangci-lint | v2.x son | `brew install golangci-lint` | `make lint` |
| A3 | govulncheck | golang.org/x/vuln son | `go install golang.org/x/vuln/cmd/govulncheck@<sürüm>` | `make vuln`. Not: çalışırken vuln.go.dev'den zafiyet veritabanını çeker (ağ erişimi) |
| A4 | OPA CLI | v1.x son | `brew install opa` | `opa test` |

## B. npm (scanners/jsts, `npm install --ignore-scripts`, package-lock commit edilir)

| # | Ad | Sürüm | Neden |
|---|---|---|---|
| B1 | typescript | 5.9.x / 6.x (JS Compiler API'si olan son seri; Go'ya port edilen TS 7 değil) | Compiler API + TypeChecker (ADR 0002) |
| B2 | vitest | son kararlı | TS testleri |
| B3 | @types/node | 22.x | tip tanımları |

## C. Go modülleri (go.sum commit edilir)

| # | Modül | Neden |
|---|---|---|
| C1 | github.com/open-policy-agent/opa/v1 | gömülü Rego motoru (ADR 0004) |
| C2 | github.com/transparency-dev/tessera | POSIX günlük (ADR 0007) |
| C3 | github.com/transparency-dev/merkle | dahil etme kanıtı doğrulama |
| C4 | golang.org/x/mod (sumdb/note) | C2SP signed-note checkpoint |
| C5 | github.com/santhosh-tekuri/jsonschema/v6 | CycloneDX şema doğrulaması |

Kendim yazacaklarım (bağımlılık yok): in-toto Statement yapıları, DSSE PAE, RFC 8785 JCS (RFC test vektörleriyle).

## D. Veri dosyaları

| # | Dosya | Kaynak | Neden |
|---|---|---|---|
| D1 | bom-1.7.schema.json + referans verdiği spdx.schema.json, jsf-0.82.schema.json | github.com/CycloneDX/specification, `1.7` etiketi | WP3 şema doğrulaması |
| D2 | BSI TR-02102-1, sürüm 2026-01 (PDF) | bsi.bund.de | WP4 kural atıfları |
| D3 | BSI'nin Classic McEliece duyurusu | bsi.bund.de | WP4 McEliece kuralı |
| D4 | RFC 7465, 7568, 8996, 9325 (düz metin) | rfc-editor.org | `ietf-tls-baseline` kural atıfları |

Hepsi `docs/sources/` ya da `internal/cbom/schema/` altına SHA-256 ile kaydedilir.
