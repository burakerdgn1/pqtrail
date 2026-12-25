# Kaynak notu: BMDS, BMI ve BSI, PQC geçiş kılavuzu (Leitlinie)

- Kaynak: "Nationale Umsetzung der EU-Roadmap zur Umstellung auf Post-Quanten-Kryptografie – Gemeinsame Leitlinie von BMDS, BMI und BSI", 10 sayfa, Almanca. Kapak tarihi **11. September 2026**, künyede "Stand August 2026", ürün numarası BMI26024 (s. 10). Görev metni yayın için Ekim 2026 der; belgenin içinde Ekim tarihi geçmez. Dosya adı görevdeki adı korur, paket belgenin kendi tarihini kullanır.
- Dosyalar: `docs/sources/BSI-Leitlinie-Umstellung-PQC-2026-09-11-de.pdf` ve `.txt`. Metin sürümü yayımlanmadı. `pdftotext` bu makinede kurulu değil ve R2'de yok; metin macOS PDFKit ile çıkarıldı. Sayfa ayraçları (`=== PAGE n ===`) o araçtandır. Şekiller metinde yoktur; ikisi PDF'ten gözle okundu.
- **Niteliği: tavsiye.** "strukturierte Empfehlungen" (§2, s. 5); süreler "dringende Empfehlungen"dır ve bağlayıcı kılınmaları için ayrıca karar gerekir (§4.1, s. 6). Yükümlülük iki yerde anılır: onaylı VS ürünleri için bağlayıcı süreler (§4.1, s. 6) ve BSIG §30, önemli ve çok önemli kuruluşların önlemlerinin tekniğin gelinen düzeyine uyması (§4.4, s. 7). İkisi de kılavuzdan değil, başka düzenlemelerden gelir.

## Öneriler, tarihler, eşikler

| Yer | İçerik | Tarih |
|---|---|---|
| Özet, s. 2; §3, s. 5 | Yüksek riskli kullanım durumları "sollten bis Ende 2030 quantensicher sein" | 2030 sonu |
| §3, s. 5 | Orta riskli kullanım durumları için aynısı | 2035 sonu |
| Özet, s. 2; §4, s. 6 | 2035'e kadar geçiş "für nahezu alle Systeme" / "so viele Systeme wie möglich" | 2035 |
| Abb. 2, s. 5 | "Zum 31.12.2026": sorumluluklar ve bağlayıcı uygulama planları belirlenir | 31.12.2026 |
| Abb. 2, s. 5 | "Zum 31.12.2030": yüksek riskli kullanım durumları kuantum güvenlidir; yeni alımlarda "nach Möglichkeit" yalnız kuantum güvenli ürünler, en az kuantum güvenli güncelleme olanağı | 31.12.2030 |
| Abb. 2, s. 5 | "Zum 31.12.2035": orta riskte geçiş bitmiştir; düşük riskte ("geringem Risiko") "so weit wie möglich" bitmiştir | 31.12.2035 |
| §4, s. 6 | Hazırlık ve planlama (PQC-Readiness) bitmiş, ilk adımlar başlamış olmalı | 2026 sonu |
| §4.3, s. 7 | Kripto envanterinin ilk hali; CBOM (CycloneDX) yardımcı araç olarak anılır | 2026 sonu |
| §4.4, s. 7 | Hibrit düzenekler önerilir | – |
| §4.5, s. 7–8 | Risk üç etkene bağlı: yöntemin saldırıya açıklığı, beklenen zarar, geçiş için gereken süre ve emek | – |
| §4.6, s. 8 | Yeni geliştirmelerde yalnız kuantum güvenli yöntemler | – |
| §3, s. 5 | Süre tutulamazsa bireysel risk değerlendirilmeli | – |

- §2 (s. 5): "Die empfohlenen Zeitschienen der EU-Roadmap werden übernommen."
- Kaynakçada (s. 9) NIS CG belgesi: "A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography. Part 1, Version: 1.1, EU PQC Workstream vom 11.06.2025". Başlık, sürüm ve tarih böylece ikincil olarak doğrulanır; NIS CG metninin kendisi hâlâ depoda yoktur.

## Metinde olmayanlar (kurala girmez, `UNVERIFIED.md`'ye yazılır)

- Risk sınıfı için sayısal ölçüt. `critical`/`high` → "hoch", `normal` → "mittel" eşlemesi pqtrail kararıdır; ayrıntı için belge EU-Roadmap'e ve PQC Migration Handbook'a gönderir (§4.5, s. 8).
- `none` kritikliğinin (test, örnek) düşük risk sayılıp sayılmadığı. pqtrail saymaz ve tarih vermez (pqtrail kararı).

## Mevcut paketlerle çakışan noktalar

- `nis-cg-roadmap@2025-06`: tarihler aynı (2030, 2035), kaynak farklı. Eski paket NIS CG'yi BaFin'in özetinden aktarır; yeni paket yalnız Alman kılavuzuna atıf yapar.
- `bafin-am-11-2026`: envanter için BaFin 2028 sonunu (3.3), kılavuz ilk hali için 2026 sonunu verir. Hedef kitleleri farklıdır; pqtrail ikisini birleştirmez.
- `tr-02102-1`: klasik anahtar anlaşması için 2031, çok yüksek korumada 2030; imzalar için 2035. Kılavuz algoritma değil kullanım durumu sınıfına tarih verir.
