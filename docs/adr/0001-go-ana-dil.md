# ADR 0001: Ana dil Go 1.27

- Durum: Kabul edildi (15.12.2026)

## Bağlam
pqtrail hem kriptografi tarar hem kendi kanıtlarını post-kuantum imzayla imzalar. İmzalayıcı, doğrulayıcı, günlük ve politika motoru aynı süreçte, harici kripto bağımlılığı olmadan çalışmalı. Doğrulayıcı ileride WebAssembly'ye derlenecek (F4).

## Karar
Ana dil Go 1.27. `crypto/mldsa` (FIPS 204) ilk kez 1.27 standart kütüphanesinde; `crypto/mlkem`, `crypto/ed25519`, `crypto/tls` (X25519MLKEM768) zaten var. `go.mod` içinde `go 1.27`; Makefile `GOTOOLCHAIN=local` ile çalışır, toolchain kendiliğinden indirilmez (R2).

## Alternatifler
- Rust: güçlü tip sistemi, ama ML-DSA için üçüncü taraf crate gerekir; Tessera, OPA, in-toto ekosistemi Go'da.
- Go 1.26 + üçüncü taraf ML-DSA (ör. cloudflare/circl): ek bağımlılık ve denetim yükü; standart kütüphane varken gereksiz.
- TypeScript her yerde: imza ve günlük tarafında olgun kütüphane yok.

## Sonuç
Tek statik ikili. Bedeli: JS/TS tarayıcısı ayrı bir TypeScript paketi (ADR 0002) ve iki dil arasında JSON sözleşmesi. Yerelde şu an Go 1.26.1 var; 1.27 kurulumu R2 onayı bekliyor.
