# pqtrail kendi CBOM'u (19.12.2026)

Kaynak ağacın bir kopyası tarandı (`scripts/own-cbom.sh`). Kopyada `.git`, `node_modules`, `_to_delete/`, `pqtrail-keys/` ve derleme çıktıları yoktu. Politika ve tarayıcı kopyanın dışındaydı. Hedef adı `pqtrail`; commit yok, çünkü kopya git deposu değildi.

- Profil: `de-finance@2026-12`
- Değerlendirme tarihi: 2026-12-19
- CBOM: `sha256:8850867d81a4dd2f77bc6735aef59f988225b4ff223c900e1d40b87d7a71bd20`
- Varlık: 92
- Bulgu: critical 9, high 40, medium 106, low 45, info 39
- Dosya: 405 JS/TS dosyası tarandı

`verify --reevaluate` geçti. Tanık yoktu.

## Sınırlar

- JS/TS tarayıcısı Go kaynaklarını görmez. Bu CBOM pqtrail'in Go kripto kullanımının envanteri değildir.
- Korpus örnekleri bilinçli zayıf kripto taşır; sayılar ürün kodunun tek başına ölçümü değildir.
- Dondurulmuş dış ölçüm precision 0,933, recall 0,833 değişmedi.
- İmzalı yayın CBOM'u değildir; yerel ölçümdür.
