# Demo: F8 senaryosu (19.12.2026)

Hedef: `corpus/migrate-app`. Profil: `de-finance@2026-12`. Tarih: 2026-12-19. Tanık yok.

Komutlar: `docs/demo.md`.

## Sonuç

- 6 varlık; critical 1, high 4, medium 12, low 4, info 1
- CBOM `sha256:0167e6dbb01e7430393868fcd7fb20c9505511ffc2ded2f8c1f2fdf93d25e701`
- `verify --reevaluate` geçti (`verify.txt`)
- Paketin bir baytı değişince `verify` düştü (`verify-tampered.txt`)

## Bilinen kırmızı

- Hibrit TLS grubu bu senaryoda ölçülmedi. F6 kaydı: örnek uçta `X25519MLKEM768` yok; bulgu açık kalır.
- Dondurulmuş dış ölçüm hedefi tutmadı: precision 0,933, recall 0,833.
- v0.8.0 imzalı artefaktlar public release'tedir. Yerel snapshot ayrıdır ve sürüm değildir.

Özel anahtar bu dizinde yoktur.
