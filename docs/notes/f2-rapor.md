# F2 bitiş raporu (16.12.2026)

**Teslim edilen**
- Politikalar: `tr-02102-1@2026-01` (65 kural), `bafin-am-11-2026@2026-12-07`, `nis-cg-roadmap@2025-06`; `opa test policy/` 293/293.
- Bağlam dosyası, Mosca modeli, yol haritası (`roadmap.md`/`.json`, imzalı raporda), çoklu politika ve değerlendirme kümesi.
- `pqtrail export cbomkit` ve upstream taslağı (`docs/upstream/`).
- Tarayıcı: test kodu işareti, anahtar türü izleme, modül/yan etki çözümlemesi, ek paketler.
- Demo: güncel demo `demo/npm-2026-12-17/`.

**Ölçüm** (`olcum-heldout.md`)

| Küme | Kullanım | TP/FP/FN | Precision | Recall |
|---|---|---|---|---|
| heldout (58 örnek), F2-7 öncesi | ilk | 143/18/43 | 0,888 | 0,769 |
| heldout-2 (46 örnek), `77ddb78` | ilk | 144/0/0 | 1,000 | 1,000 |
| korpus (88 örnek) | örneklem içi | 240/0/0 | 1,000 | 1,000 |

heldout-2 sonucu genel başarı kanıtı değildir: yazar aynı model ailesinden ve `corpus/jsts/CONVENTIONS.md`'yi okudu; inceleme korpus dışında 8 yüksek yanlış "resolved" buldu (düzeltildi). G1-G11 düzeltmelerinden sonra iki küme de gerilemedi (tekrar kullanım).

**İnceleme:** `review-F2.md` (5 yüksek, 28 orta, 18 düşük) ve tarayıcı ek turu `review-F2-C.md` (G1-G11). Yüksek bulguların hepsi testle giderildi.

**Denetim:** `make check` yeşil (vitest 591). Faz sonu fuzz: keyfiles dışındaki 17 hedef, 30'ar saniye, hata yok.

**Kabul ölçütü:** her kuralın testi ve atfı var. "Dışa aktarılan politika CBOMkit OPA arayüzünde çalışıyor" **kısmen**: arayüzün karşılıklarıyla denendi, çalışan CBOMkit ile denenmedi.

**Açıklar**
- NIS CG birincil metni yok (`insan-gerekli.md`); NIS paketi ikincil atıflı.
- Tarayıcı: `Object.values/entries`, `Array.from` kopyasına yazma; re-export takma adı; kripto işlevinin proje işlevine değer olarak verilmesi.
- B20, B21 (düşük) açık; bazı mesaj metni mutasyonları testlerce yakalanmıyor.
- Etiket/IV uzunluğu ve RNG sınıfı kuralları tarayıcı bu alanları üretmediği için pratikte tetiklenmiyor.
