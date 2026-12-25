# Doğrulanamayan / yorum gerektiren noktalar (pqc-leitlinie-de)

Kaynak: `docs/sources/BSI-Leitlinie-Umstellung-PQC-2026-09-11-de.pdf`. Metin sürümü (`.txt`) PDF'ten çıkarıldı; şekiller (s. 2 ve s. 5) metinde yoktur. Abbildung 2 (s. 5) PDF'ten gözle okundu ve kaynak notuna yazıldı; tarihleri kurallardaki tarihlerle aynıdır.

## NIS CG yol haritası

- doğrulanamadı: NIS CG yol haritasının birincil metni hâlâ elimizde yok. Kılavuzun kaynakçası (s. 9) başlığı, bölümü, sürümü ve tarihi verir: "A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography. Part 1, Version: 1.1, EU PQC Workstream vom 11.06.2025". Bu bilgi ikincildir. Kurallar o metne atıf yapmaz.
- doğrulanamadı: Kılavuzun "Die empfohlenen Zeitschienen der EU-Roadmap werden übernommen" cümlesinin (2, s. 5) AB metniyle örtüşüp örtüşmediği. Karşılaştırma yapılamadı.
- doğrulanamadı: Birincil AB metnindeki risk ölçütleri, bölüm ve sayfa numaraları ile ara hedefler. Hiçbiri kodlanmadı.

## Risk sınıfları ve tarihler

- doğrulanamadı: "hoch", "mittel" ve "niedrig" için ölçülebilir ölçüt. Kılavuz üç etken sayar (4.5, s. 8) ve ayrıntı için EU-Roadmap ile PQC Migration Handbook'a gönderir; ikisi de depoda yok. `critical`/`high` → "hoch" ve `normal` → "mittel" eşlemesi pqtrail kararıdır.
- doğrulanamadı: Uzun koruma süresinin (Mosca) yüksek risk ölçütü olup olmadığı. Kılavuz "Store now, decrypt later" ve uzun geçiş sürelerini aciliyet nedeni sayar (1, s. 4), ama risk sınıfına bağlamaz. Mosca bu yüzden burada kullanılmaz; `normal` ama uzun ömürlü veri taşıyan varlık 2035 alır.
- kodlanmadı: Düşük risk. Abbildung 2 (s. 5) geçişin düşük riskli kullanım durumlarında 31.12.2035'e kadar "so weit wie möglich" bitmesini ister. pqtrail bağlamında düşük risk sınıfı yoktur; `normal` "mittel" sayılır. `none` (test, örnek) kullanım durumu sayılmaz ve son tarih almaz; bu bir pqtrail kararıdır.
- "bis Ende 20XX" ilgili yılın 31 Aralık günü olarak kodlandı; Abbildung 2 (s. 5) "Zum 31.12.2030" ve "Zum 31.12.2035" der.
- yorum: Sürüm olarak kapak tarihi (11.09.2026) alındı; künye "Stand August 2026" der (s. 10).
- yorum: Tüm önem dereceleri, son tarih sonrası `critical` ve `none` için `info` pqtrail kararıdır.
- yorum: LEITLINIE-NOT-ASSESSED kılavuzun bir ifadesi değildir; `source` alanı pqtrail paketini gösterir.

## Kodlanmayanlar

- kodlanmadı: 2026 sonu hedefleri: hazırlık ve planlama ("PQC-Readiness", 4, s. 6), kripto envanterinin ilk hali (4.3, s. 7). Kurumsaldır, tek varlıktan ölçülemez. BaFin envanter için 2028 sonunu verir; iki belgenin hedef kitlesi farklıdır, pqtrail tarihleri birleştirmez.
- kodlanmadı: 31.12.2030'dan başlayarak yeni alımlarda olabildiğince yalnız kuantum güvenli ürünler, en az kuantum güvenli güncelleme olanağı (Abbildung 2, s. 5). Kurumsaldır.
- kodlanmadı: Yeni geliştirmelerde yalnız kuantum güvenli yöntemler (4.6, s. 8). CBOM bir kullanımın yeni geliştirme olup olmadığını göstermez.
- kodlanmadı: Hibrit yöntem önerisi (4.4, s. 7). Saf PQ ve hibrit varlıklar ayrım yapılmadan bulgusuz kalır.
- kodlanmadı: BSIG § 30 yükümlülüğü (4.4, s. 7). Yükümlülük yasadan gelir, kılavuzdan değil; kurumun kapsamda olup olmadığı CBOM'dan görülmez.
- kodlanmadı: Koordinasyon birimi, tedarik zinciri, satın alma, risk yönetimine yerleştirme (4.2, s. 6; 4.5, s. 7–8; 4.6, s. 8).
- kodlanmadı: Protokol, sertifika ve anahtar dosyası için türe özgü kural. Kılavuz bunlar için ayrı ölçüt vermez; risk ve NOT-ASSESSED kuralları uygulanır.
- not: Kılavuz, kuantum bilgisayarlarda sıçrama olursa takvimin uyarlanabileceğini söyler (1, s. 3). Yeni baskı çıkınca yeni paket sürümü gerekir.
