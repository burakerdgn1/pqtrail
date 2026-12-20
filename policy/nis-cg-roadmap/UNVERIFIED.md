# Doğrulanamayan / yorum gerektiren noktalar (nis-cg-roadmap)

**Birincil metin doğrulanmadı.** NIS CG yol haritası elimizde yok ve indirilmedi (`docs/notes/insan-gerekli.md`). Bu paketteki her şey BaFin AM 11/2026, Bölüm 2 Abs. 2'deki özet üzerinden ikincil atıftır (`docs/sources/BaFin-AM-11-2026.txt`).

- doğrulanamadı: Belgenin tam başlığı ve "2025-06" sürümü. BaFin metni yalnız "EU-Roadmap der NIS-Kooperationsgruppe" der, başlık ve tarih vermez. İkisi proje planından alındı.
- doğrulanamadı: "Hochrisiko" ve "mittleres Risiko" tanımları. Özet tanım vermiyor. `critical`/`high` → yüksek risk ve `normal` → orta risk eşlemesi pqtrail kararıdır.
- doğrulanamadı: Uzun koruma süresinin (Mosca) yüksek risk ölçütü olup olmadığı. Bu yüzden Mosca burada kullanılmaz; `normal` ama uzun ömürlü veri taşıyan varlık 2035 alır. Birincil metin gelince ilk bakılacak nokta budur.
- doğrulanamadı: "weitestmögliche Migration anderer Systeme" için tarih. Cümle belirsiz; 2035'in bu gruba da uygulandığı doğrulanamadı. NIS-CG-NONE bu yüzden son tarih taşımaz.
- doğrulanamadı: Birincil metindeki bölüm ve sayfa numaraları ile özette geçmeyen ara hedefler (varsa). Hiçbiri kodlanmadı.
- yorum: "bis Ende 20XX" ilgili yılın 31 Aralık günü olarak kodlandı.
- yorum: `none` için ayrı `info` bulgusu ve tüm önem dereceleri pqtrail kararıdır.
- yorum: NIS-CG-NOT-ASSESSED yol haritasının bir ifadesi değildir; `source` alanı pqtrail paketini gösterir, derecesi (medium) pqtrail kararıdır.
- Eylem: Birincil PDF `docs/sources/` altına konursa kurallar, eşleme ve atıflar ona göre yeniden doğrulanmalı.

## F3-5: protokol, sertifika, anahtar dosyası

- kodlanmadı: varlık türüne özgü kural yok. Depodaki tek kaynak (BaFin AM 11/2026 özeti) protokol, sertifika ya da anahtar dosyası için bir şey söylemez; mevcut risk ve NOT-ASSESSED kuralları uygulanır.
