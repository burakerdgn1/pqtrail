# ADR 0004: Politika motoru OPA/Rego

- Durum: Kabul edildi (15.12.2026)

## Bağlam
TR-02102, BaFin ve NIS CG kuralları zamanla değişir, sürümlenmeli, test edilmeli ve denetçi tarafından yeniden çalıştırılabilmeli.

## Karar
OPA, Go kütüphanesi olarak gömülür (`github.com/open-policy-agent/opa/v1/rego`). Politikalar `policy/<paket>/` altında Rego + `opa test` testleri. Her kural kaynak belge, sürüm ve bölüm atfı taşır. Değerlendirme sonucu motor sürümünü, politika sürümünü ve politika paketinin hash'ini içerir.

## Alternatifler
- Go içinde sabit kodlu kurallar: test edilebilir ama denetçi için okunaksız, sürümleme zor.
- CEL: daha küçük, ama paket/test ekosistemi zayıf.
- CBOMkit Themis: ihracat hedefi olarak kalır (F2), birincil motor değil.

## Sonuç
OPA büyük bir bağımlılık ağacı getirir; `govulncheck` ile izlenir.
