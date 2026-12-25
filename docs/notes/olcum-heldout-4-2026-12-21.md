# Held-out JS/TS korpus 4: ilk ölçüm

Bu not `corpus/jsts-heldout-4` kümesinin **ilk kullanımıdır**. Dondurulmuş dış ölçüm değişmedi: precision 0,933, recall 0,833 (`docs/notes/olcum-dis-korpus.md`). İç korpus 1,0 genel başarı değildir. Bu sayı dondurulmuş kaydın veya README Measurements satırının yerine geçmez.

## Yöntem

- Tarih: 21.12.2026
- Ağaç: `f29a611` (korpus + etiket incelemesi commit'inden sonra)
- Korpus: `corpus/jsts-heldout-4`, 30 örnek
- Tarayıcı: mevcut `scanners/jsts/dist/measure.js`. Tarayıcı ve expected dosyaları değişmedi.
- Komut: `node dist/measure.js --corpus ../../corpus/jsts-heldout-4`. Eşik bayrağı yok. `make check` eşiği düşürülmedi.
- Bu ortamda `process.argv` yalnızca node yolunu taşıdığı için çıplak CLI `main` çağrısını çalıştırmadı. Aynı `dist/measure.js` dosyası, argv geri konarak kendi giriş noktasından koşturuldu. Eşik bayrağı yine yoktu.
- Ölçümü korpusu yazmayan ayrı ajan yaptı. Ham döküm repoda yok.

Ölçüm anahtarı occurrence demetidir; küme README'sindeki CBOM `evidence.occurrences` toplamı ile birebir aynı sayı olmak zorunda değildir.

## Toplam

| Küme | Örnek | TP | FP | FN | Bulgu | Precision | Recall |
|---|---|---|---|---|---|---|---|
| held-out-4, ilk kullanım | 30 | 80 | 2 | 0 | 82 | **0,976** | **1,000** |

Ham precision 0,975609756097561, üç ondalık 0,976. Ham recall 1, üç ondalık 1,000.

Hedef (precision ≥ 0,95, recall ≥ 0,90) bu ilk koşuda **tuttu**.

## Sınırlar

- Korpusu yazan ajan tarayıcı kodunu okumadı. Yazar, tarayıcının yazarıyla aynı model ailesindendir; küme held-out'tur ama tam bağımsız değildir.
- Bu oran gerçek depolardaki başarının kanıtı değildir.
- Dondurulmuş dış ölçüm 0,933 / 0,833 olarak kalır.
