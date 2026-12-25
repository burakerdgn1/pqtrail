# Taze dış ölçüm, B2 sonrası (aynı 60 örnek)

Bu not dondurulmuş kaydın yerine geçmez. Dondurulmuş dış ölçüm değişmedi: precision 0,933, recall 0,833, 17.12.2026, 60 örnek, `docs/notes/olcum-dis-korpus.md`.

İç korpus 1,0 genel başarı değildir. Hedef (precision ≥ 0,95, recall ≥ 0,90) bu koşuda da **tutmadı**.

Bu, dış korpusun B2 tarayıcı değişikliğinden sonraki kullanımıdır. Önceki taze kayıt `docs/notes/olcum-taze-2026-12-20.md` içindedir.

## Yöntem

- Tarih: 21.12.2026
- Korpus: `~/Code/pqtrail-corpus-ext` (depo dışında, salt okunur), 60 örnek, 252 etiket. Korpus yazılmadı.
- Tarayıcı: `scanners/jsts`, ağaç `40c6ff0`, tarayıcı commit `51836c3`. Örnek başına bir kez. Yalnız JS/TS tarayıcısı koştu.
- İlk B2 koşusu `45c8e77` üzerinde aynı toplamları verdi; bu not son tarayıcı commit'inden sonraki koşuyu kaydeder.
- Dönüştürücü ve eşleştirici: `tools/extcorpus/convert.py` ve `match.py`, değiştirilmedi. SHA-256 ölçüm öncesi ve sonrası aynı kaldı: `convert.py` `33a47487e9e558205f0c36253f95169144ddb31f539385baac6bd8266c9ce0bd`, `match.py` `7b4248b9d969a48b65d3de47b0868289a76f17701655d57ee9fb8a618379396e`.
- Eşleme `tools/extcorpus/README.md`.
- Ölçümü tarayıcıyı değiştirmeyen ayrı ajan yaptı. Ham döküm repoda yok.

## Toplam

| Küme | Etiket | Bulgu | Birebir | Kural farkı | FN | FP | Tuzak FP | Precision | Recall |
|---|---|---|---|---|---|---|---|---|---|
| **toplam** | 252 | 258 | 204 | 16 | 32 | 38 | 1 | **0,853** | **0,873** |
| codex | 104 | 103 | 79 | 7 | 18 | 17 | 0 | 0,835 | 0,827 |
| gemini | 148 | 155 | 125 | 9 | 14 | 21 | 1 | 0,865 | 0,905 |

Ham precision 0,8527, üç ondalık 0,853. Ham recall 0,873. Katı precision / recall: 0,791 / 0,810.

Tuzak yanlış pozitif sayısı 1. Bu sayı dondurulmuş kayıttaki 0 tuzak FP'nin yerine geçmez.

Önceki taze koşu (21.12.2026, tarayıcı değişmeden) ham precision 0,8527, recall 0,873 idi. Bu B2 koşusu üç ondalıkta aynı 0,853 / 0,873 sonucunu verdi. Hedef yine tutmadı.

README Measurements bölümü yalnız dondurulmuş kaydı gösterir.

Not (24.12.2026): Üstteki satır yazıldığı günün README'sini anlatır; README 23.12.2026'dan beri dondurulmuş kaydın (0,933 / 0,833) yanında bu sonucu da (0,853 / 0,873, hedef tutmadı) ayrı bir koşu olarak yazar. Ölçülen sayılar değişmedi.
