# Public kopya fark listesi (21.12.2026)

Bu paket public kopyayı okudu ve farkı kaydetti. Public kopyaya dosya kopyalanmadı, public commit yok, push yok. `docs/notes/defter.md` public kopyaya konmadı. Public kopya bu pakette güncellenmedi.

Karşılaştırma: `f7` izlenen dosyalar ile public kopyanın izlenen dosyaları. Public çalışma ağacındaki `node_modules`, `dist`, `bin` ve üretilmiş wasm/demo dosyaları kaynak farkı sayılmadı.

## Public README sınırları

| Sınır | Public README |
|---|---|
| early development; not for production | var: Status ve Limits, "Early development; not for production." |
| frozen precision 0.933, recall 0.833; hedef 0.95 / 0.90 tutmadı | var: Measurements, "Frozen external JS/TS measurement (17.12.2026, 60 samples): precision 0.933, recall 0.833. The target of 0.95 / 0.90 was not met." |
| own CBOM JS/TS taramasıdır, Go envanteri değildir | var: Status CBOM satırı, "Own CBOM is a JS/TS scan, not a Go inventory." Limits aynı sınırı tekrarlar. |
| yerel cosign, Rekor yok, `--insecure-ignore-tlog` | var: Status evidence satırı ve Limits. |
| provenance yerel kayıttır, SLSA Build L3 değildir | var: Status evidence satırı ve Limits. |
| F7 kapanmadı | var: Status limits satırı ve Limits, "F7 is not closed." |

Eksik sınır yok.

## Taze 0.853 / 0.873

Public `README.md` ve public `docs/` içinde `0.853`, `0.873`, `0,853`, `0,873` ve `olcum-taze` yok. Taze sayı public'te yeni başarı gibi yazılmıyor. Public Measurements yalnız dondurulmuş 0.933 / 0.833 kaydını gösterir.

## `f7`'de olup public'te olmayan iç dosyalar

Dışa aktarma betiği şunları çıkarır; public kopyada yoklar:

- `docs/notes/defter.md`
- `docs/notes/review-*.md` (22 dosya: `review-F1.md` … `review-F8-sign.md`, `review-jsts-recall.md`, `review-readme-en.md`)
- `docs/notes/ilerleme/*.md`
- dışa aktarma betiğinin çıkardığı parked yollar

Betik dışlamadığı halde public izlenen ağaçta olmayanlar:

- `docs/notes/olcum-taze-2026-12-20.md` — A2 sonrası `f7`'de; public son aktarımdan sonra güncellenmedi.
- `docs/design/review-f5-2.md` — `f7`'de 20.12.2026'dan beri var; public izlenen ağaçta yok. `scripts/export-public.sh` bu yolu dışlamaz.

Public `docs/design/review.md` ve `docs/design/review-2.md` durur; bunlar `docs/notes/review-*.md` değildir.

## AGENTS.md dal satırı

Public ve `f7` `AGENTS.md` aynı cümleyi taşır: `Work happens on branch \`f4\` (local only, never pushed).` Çalışma ağacı `f7`'dir. Bu paket `AGENTS.md` yazmadı.

## İçerik farkı (her iki ağaçta da izlenen dosyalar)

| Dosya | Fark |
|---|---|
| `docs/threat-model.md` | Public hâlâ "UI yoktur." `f7` A1 ile UI vardır der. |
| `docs/notes/f3-rapor.md` | Public hâlâ "TR-02102-2 repoda yok." `f7` A1 ile paketin ve kaynakların repoda olduğunu yazar. |
| `docs/decisions.md` | Public 20.12.2026 SECURITY satırında biter. `f7` 21.12 AGENTS/`f4` ve taze ölçüm satırlarını ekler. |
| `docs/notes/insan-gerekli.md` | `f7` 21.12 AGENTS.md `f4` / ağaç `f7` kaydını ekler. Public'te bu kayıt yok. |
| `docs/notes/indirmeler.md` | `f7` 20.12.2026 CBOMkit 2.5.0 / `main` / `2.x` satırlarını taşır. Public bu üç satırı taşımaz. |
| `docs/upstream/cbomkit-opa-policies.md` | Public hedefi `PQCA/cbomkit` yazar. `f7` hedefi `cbomkit/cbomkit` yazar; `main` ve `3.x` notu vardır. |

`README.md` içeriği iki ağaçta aynıdır.

## Public'te olup `f7`'de olmayan izlenen dosya

Yok. Public izlenen dosya sayısı 1874. `f7` dışa aktarma kümesi şu an 1876; fark yukarıdaki iki eksik yoldur.

## `scripts/check-public.sh`

Komut: `scripts/check-public.sh` public kopya üzerinde. Çıkış kodu 0. Çıktı: `releasecheck: OK`. Betik public kopyayı değiştirmedi.

## Bu paketin sınırı

Public'e defter kopyalanmadı. Bu paket public'i güncellemedi. Push yok. Public README sınırları duruyor; public ağaç `f7`'nin A1/A2 belgelerini ve yukarıdaki iki eksik yolu taşımıyor. Düzeltme bu pakette yapılmadı.
