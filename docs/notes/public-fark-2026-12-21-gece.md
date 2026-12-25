# Public kopya fark listesi (21.12.2026, gece)

Bu paket public kopyayı okudu. Public kopyaya yazılmadı, public commit yok, push yok. `docs/notes/defter.md` public kopyaya konmadı. Public çalışma ağacı temizdi.

Karşılaştırma: `f7` izlenen belge dosyaları ile public izlenen belge dosyaları. Belge: `README.md`, `SECURITY.md` ve `docs/` altındaki izlenen dosyalar. `node_modules`, `dist` ve `bin` bakılmadı.

## README

Public ve `f7` `README.md` aynıdır. Dondurulmuş dış ölçüm ve tutmayan hedef iki yerde durur:

- Status tablosu: "measurement target 0.95 / 0.90 was not met" ve "precision 0.933, recall 0.833".
- Measurements: "Frozen external JS/TS measurement (17.12.2026, 60 samples): precision 0.933, recall 0.833. The target of 0.95 / 0.90 was not met."

## Taze 0.853 / 0.873

Public izlenen `.md` ve `.txt` dosyalarında `0.853`, `0.873`, `0,853` ve `0,873` yok. Taze sayı public'te yok.

## Defter ve inceleme notları

Public izlenen ağaçta `docs/notes/defter.md` yok. `docs/notes/review-*.md` yok; `f7`'de 23 dosya var. Public `docs/design/review.md` ve `docs/design/review-2.md` durur. Bunlar `docs/notes/review-*.md` değildir. `docs/design/review-f5-2.md` yalnız `f7`'dedir.

## Yalnız `f7`'de olan belgeler

Dışa aktarma betiği bunları çıkarır:

- `docs/notes/defter.md`
- `docs/notes/ilerleme/` altındaki 12 not
- `docs/notes/review-*.md`, 23 dosya

Betik dışlamadığı halde public izlenen ağaçta olmayanlar:

- `docs/design/review-f5-2.md`
- `docs/notes/olcum-taze-2026-12-20.md`, `olcum-taze-2026-12-21-b2.md`, `olcum-heldout-4-2026-12-21.md`, `olcum-heldout-4-ikinci-2026-12-21.md`
- `docs/notes/faz-b-kapanis-2026-12-21.md`, `public-fark-2026-12-21.md`, `kural-kimligi-2026-12-21.md`, `ice-aktarim-envanter-2026-12-21.md`
- 21.12.2026 kaynak notları: TR-02102-1, TR-02102-2, BaFin, IETF, NIS CG, SHA-256 ve bu gecenin yorum/sınır notları

Public'te olup `f7`'de olmayan izlenen belge yok.

## İki ağaçta da olup metni farklı belgeler

| Dosya | Fark |
|---|---|
| `docs/threat-model.md` | Public "UI yoktur" der. `f7` UI vardır der. |
| `docs/notes/f3-rapor.md` | Public "TR-02102-2 repoda yok" der. `f7` paketin ve kaynakların repoda olduğunu yazar. |
| `docs/decisions.md` | Public 20.12.2026 SECURITY satırında biter. `f7` 21.12 satırlarını ekler. |
| `docs/notes/insan-gerekli.md` | `f7` 21.12 AGENTS.md `f4` ve `dist` bağı kayıtlarını ekler. Public'te bu kayıtlar yok. |
| `docs/notes/indirmeler.md` | `f7` 20.12.2026 CBOMkit 2.5.0, `main` ve `2.x` satırlarını taşır. Public bu üç satırı taşımaz. |
| `docs/upstream/cbomkit-opa-policies.md` | Public hedefi `PQCA/cbomkit` yazar. `f7` hedefi `cbomkit/cbomkit` yazar. |

`SECURITY.md` iki ağaçta aynıdır.

## Bu paketin sınırı

Public güncellenmedi. Push yok. README'deki dondurulmuş 0,933 / 0,833 ve tutmayan 0,95 / 0,90 hedefi duruyor. Taze 0,853 / 0,873 public'te yok. Defter ve `docs/notes/review-*.md` public'te yok.
