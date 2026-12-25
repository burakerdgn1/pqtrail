# Held-out JS/TS korpus 4: ikinci ölçüm

Bu not `corpus/jsts-heldout-4` kümesinin **ikinci kullanımıdır**. İlk kullanım `docs/notes/olcum-heldout-4-2026-12-21.md` içindedir. Dondurulmuş dış ölçüm değişmedi: precision 0,933, recall 0,833 (`docs/notes/olcum-dis-korpus.md`). İç korpus 1,0 genel başarı değildir. Bu sayı dondurulmuş kaydın veya README Measurements satırının yerine geçmez.

## Yöntem

- Tarih: 21.12.2026
- Ağaç: `40c6ff0` (B2 tarayıcı birleştirmesi, CLI realpath düzeltmesi ve inceleme kapanışından sonra)
- Tarayıcı commit: `51836c3`
- İlk B2 ölçümü `45c8e77` üzerinde aynı toplamları verdi; bu not son tarayıcı commit'inden sonraki koşuyu kaydeder.
- Korpus: `corpus/jsts-heldout-4`, 30 örnek
- Tarayıcı: `scanners/jsts/dist/measure.js`. Tarayıcı ve expected dosyaları bu ölçümde değişmedi.
- Komut: `node dist/measure.js --corpus ../../corpus/jsts-heldout-4`. Eşik bayrağı yok. `make check` eşiği düşürülmedi.
- Komut `TOTAL` satırını yazdırdı.
- Ölçümü tarayıcıyı değiştirmeyen ayrı ajan yaptı. Ham döküm repoda yok.

Ölçüm anahtarı occurrence demetidir; küme README'sindeki CBOM `evidence.occurrences` toplamı ile birebir aynı sayı olmak zorunda değildir.

## Toplam

| Küme | Örnek | TP | FP | FN | Bulgu | Precision | Recall |
|---|---|---|---|---|---|---|---|
| held-out-4, ikinci kullanım | 30 | 80 | 2 | 0 | 82 | **0,976** | **1,000** |

Ham precision 0,975609756097561, üç ondalık 0,976. Ham recall 1, üç ondalık 1,000.

Hedef (precision ≥ 0,95, recall ≥ 0,90) bu ikinci koşuda **tuttu**. İlk kullanım toplamları da precision 0,976, recall 1,000 idi; bu koşu o sayıları hedef alarak ayarlanmadı.

## Sınırlar

- Bu oran gerçek depolardaki başarının kanıtı değildir.
- Dondurulmuş dış ölçüm 0,933 / 0,833 olarak kalır.
