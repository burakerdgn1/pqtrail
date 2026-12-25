# Taze dış ölçüm (aynı 60 örnek)

Bu not dondurulmuş kaydın yerine geçmez. Dondurulmuş dış ölçüm değişmedi: precision 0,933, recall 0,833, 17.12.2026, 60 örnek, `docs/notes/olcum-dis-korpus.md`.

İç korpus 1,0 genel başarı değildir. Hedef (precision ≥ 0,95, recall ≥ 0,90) bu taze koşuda da tutmadı.

## İki taze koşu

| Tarih | Kaynak | Precision | Recall | Not |
|---|---|---|---|---|
| 20.12.2026 | `docs/notes/defter.md` | 0,853 | 0,873 | Recall düzeltmesinden sonraki kayıt. Ham döküm repoda yok. |
| 21.12.2026 | ayrı ölçüm ajanı, aynı dönüştürücü ve eşleme | 0,8527 (üç ondalık 0,853) | 0,873 | Bu notun yeniden ölçümü. Defterdeki 0,853 / 0,873 ile aynı yuvarlak sayı. |

İki koşu üç ondalıkta aynıdır. Ham 20.12 dökümü olmadığı için 0,8527 ile o günkü ham precision birebir karşılaştırılamaz. Dondurulmuş 0,933 / 0,833 yine değişmez.

## 21.12.2026 yöntemi

- Korpus: `~/Code/pqtrail-corpus-ext` (depo dışında, salt okunur), 60 örnek, 252 etiket. Korpus yazılmadı.
- Tarayıcı: `scanners/jsts`, ağaç `1754d89`, tarayıcı commit `366d23b`. Örnek başına bir kez. Yalnız JS/TS tarayıcısı koştu.
- Dönüştürücü ve eşleştirici: `tools/extcorpus/convert.py` ve `match.py`, değiştirilmedi. Eşleme `tools/extcorpus/README.md`.
- Ölçümü tarayıcıyı değiştirmeyen ayrı ajan yaptı. Tarayıcı kodu bu pakette değişmedi.
- Bu korpusun sonraki kullanımıdır; ilk bağımsız ölçüm `olcum-dis-korpus.md` içindeki 17.12.2026 kaydıdır.

## 21.12.2026 toplam

| Küme | Etiket | Bulgu | Birebir | Kural farkı | FN | FP | Tuzak FP | Precision | Recall |
|---|---|---|---|---|---|---|---|---|---|
| **toplam** | 252 | 258 | 204 | 16 | 32 | 38 | 1 | **0,853** | **0,873** |
| codex | 104 | 103 | 79 | 7 | 18 | 17 | 0 | 0,835 | 0,827 |
| gemini | 148 | 155 | 125 | 9 | 14 | 21 | 1 | 0,865 | 0,905 |

Ham precision 0,8527, ham recall 0,873. Katı precision / recall: 0,791 / 0,810.

Tuzak yanlış pozitif 1: ext-038 `src/gateway/proxy-tls.spec.ts:9` `TLS 1.2` (`node:tls.connect`). Tuzak satırı `Math.random()` zaman sapmasıdır. Bu sayı dondurulmuş kayıttaki 0 tuzak FP'nin yerine geçmez.

README Measurements bölümü yalnız dondurulmuş kaydı gösterir.
