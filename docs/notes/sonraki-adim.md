# Sonraki adım

Tarih: 23.12.2026. Önceki sürüm (20.12.2026) git geçmişindedir.

## Sıra

1. **A0 bitti.** Denetimin yüksek kod bulguları ele alındı; arayüzün güven kökü ve demo anahtarı sınırı (İ5-02, İ5-03) açık kaldı.
2. **A bu oturum.** A0'dan kalan onay açıkları, `verify` çıkış kodu, README sınırları, plan ve ADR düzeltmeleri, yayın kökü.
3. **B1: ölçüm.** Araçtan bağımsız, sürümlü eşleştirici ve yeni bağımsız dış korpus. Bugünkü dış korpus artık held-out değildir.
4. **B2: tarayıcı.** Bilinen bir tarayıcı hatası açıktır: dönen TLS nesnesindeki `secureOptions` (İ3-05). Önceki notun "gerçek tarayıcı hatası görülmedi" cümlesi geçersizdir.
5. **C: kaynaklar.** BSI 18.12.2026 notu ve BMI/BMDS/BSI Ekim 2026 kılavuzu bsi.bund.de'den indirilir. NIS CG PDF'i Burak'tadır.
6. **D ve E:** gerçek dış CBOM içe aktarma ve benchmark.
7. **F:** dış deneme paketi.

Dondurulmuş dış ölçüm precision 0,933, recall 0,833 kalır (tarayıcı `452ce98`).

## Yapılmayacaklar

- Go tarayıcısı
- UI cilası
- SaaS
- Rekor
- SLSA L3
- OpenTelemetry
- Semgrep
- bakımcılara yazma
